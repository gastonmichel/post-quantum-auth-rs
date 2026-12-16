//! The `OAuth` 2.1 and `OpenID` Connect provider: the clients, the resources and their
//! management (OAP-11), and the authorization requests and the consents (OAP-7).
//!
//! The token endpoint is not in this version. Thus a client cannot exchange a code for a token.
//!
//! # The setup
//!
//! The builder must also have the tokens feature, because the provider signs with its keys and
//! has the same issuer. If not, `build` gives a configuration problem.
//!
//! # The authorization page
//!
//! The server shows no HTML. The application owns the authorization page, and
//! [`OAuthProviderConfig::new`] gets its path. The page must be on the origin of the base URL.
//!
//! `/oauth2/authorize` examines a request, stores it and redirects the browser to the page. The
//! query of the page has `request_id`. If the client or its redirect URI is not valid, the query
//! has only `error`: `invalid_client`, `invalid_redirect_uri` or `server_error`. The
//! page must show this error, and it must not redirect.
//!
//! The page does these steps:
//!
//! 1. It calls `POST /v1/oauth/requests/{id}/continue`.
//! 2. For `sign_in_required`, it shows the sign-in, or the step-up for a user who has a session.
//!    Then it does step 1 again.
//! 3. For `consent_required`, it shows `client_name`, `redirect_host`, `resource` and `scopes`.
//!    Then it sends the decision to `POST /v1/oauth/requests/{id}/decision`. The answer has the
//!    same three forms.
//! 4. For `redirect`, it sends the browser to `redirect_to`.
//!
//! ```javascript
//! const query = new URLSearchParams(location.search);
//! const path = `/auth/v1/oauth/requests/${encodeURIComponent(query.get("request_id"))}`;
//!
//! async function post(step, body) {
//!   const response = await fetch(`${path}/${step}`, {
//!     method: "POST",
//!     headers: { "content-type": "application/json" },
//!     body: JSON.stringify(body),
//!   });
//!   // 404: the request expired, or a different browser started it.
//!   if (!response.ok) return showError(await response.json());
//!   return next(await response.json());
//! }
//!
//! function next(answer) {
//!   switch (answer.status) {
//!     case "sign_in_required":
//!       return showSignIn(answer.request, () => post("continue", {}));
//!     case "consent_required":
//!       return showConsent(answer.request, (approve) => post("decision", { approve }));
//!     case "redirect":
//!       return location.assign(answer.redirect_to);
//!   }
//! }
//!
//! if (query.has("error")) showError({ code: query.get("error") });
//! else post("continue", {});
//! ```
//!
//! `GET /v1/oauth/requests/{id}` gives the details of the request with no session. The text of
//! `client_name` comes from an administrator. Show it as text, not as HTML.
//!
//! # The consents
//!
//! A consent belongs to one user, one client and one resource. `GET /v1/oauth/consents` lists
//! the consents of the user, and `DELETE /v1/oauth/consents/{id}` removes one. A first-party
//! client has a consent only for `offline_access`.
//!
//! # Who manages the clients and the resources
//!
//! The management routes use the contract
//! [`AdministratorAccess`](pqauth_core::contracts::AdministratorAccess) of the admin feature. An
//! administrator must have a permission, for example `oauth_client:create`, and a second factor.
//! With no admin feature, the routes give `unavailable`.
//!
//! The application uses [`AuthOAuthProvider::oauth_provider`]. These functions examine no
//! permission.
//!
//! # The secret of a client
//!
//! Only the creation and the rotation show the secret. The store has its digest. After a
//! rotation, the old secret does not operate.
//!
//! # Pair-wise subjects
//!
//! A pair-wise client gets a `sub` that no other sector gets. Set
//! [`OAuthProviderConfig::subject_key_version`] before you create such a client.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod api;
mod authorize;
mod clients;
mod config;
mod consents;
mod feature;
mod flow;
mod grants;
mod interaction;
mod page;
mod resources;
pub mod store;
mod support;
mod types;
#[doc(hidden)]
pub mod uri;
mod values;

pub use api::{
    AuthOAuthProvider, ClientChanges, ClientCreation, OAuthProvider, PageQuery, ResourceChanges,
    ResourceCreation,
};
pub use config::OAuthProviderConfig;
pub use feature::{
    Authorize, AuthorizeForm, ChangeClient, ChangeResource, ContinueRequest, CreateClient,
    CreateResource, DecideRequest, DeleteClient, DeleteConsent, DeleteResource, GetClient,
    GetRequest, GetResource, ListClients, ListConsents, ListResources, OAuthProviderFeature,
    RotateClientSecret,
};
pub use store::{ClientAuthMethod, ConsentPolicy, GrantType, SubjectType, TokenFormat};
pub use types::{
    AuthorizeInput, Change, ChangeClientInput, ChangeResourceInput, ClientList, ClientOutput,
    ClientSecret, ConsentList, ConsentOutput, CreateClientInput, CreateResourceInput,
    CreatedClient, DecisionInput, Given, IdInput, InteractionOutput, InteractionStatus, Limit,
    ListInput, Param, RedirectUrl, RequestOutput, ResourceList, ResourceOutput, RotatedSecret,
};
