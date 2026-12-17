//! The `OAuth` 2.1 and `OpenID` Connect provider: the clients, the resources and their
//! management (OAP-11), the authorization requests and the consents (OAP-7), the token endpoint
//! (OAP-12), userinfo, discovery, introspection and revocation (OAP-13), and the logout that a
//! relying party starts (OAP-14).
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
//! A client can send an ID token as `id_token_hint`. The signed-in user must then be the user of
//! the token. If not, the answer is `sign_in_required`, also if there is a session. The page then
//! must sign out that session, or it must let the user select an account.
//!
//! # The logout page
//!
//! A relying party sends the browser to `/oauth2/end-session`. The server examines the request,
//! stores it and redirects the browser to the logout page of the application. The default path is
//! `/logout`, and [`OAuthProviderConfig::logout_page`] changes it. The endpoint ends no session.
//!
//! The query of the page has `request_id`, or only `error`: `invalid_request` or `server_error`.
//! The page does these steps:
//!
//! 1. It gets `GET /v1/oauth/logout-requests/{id}` and shows `client_name` and `redirect_host`.
//!    `ends_session` tells if the confirmation ends the session of this browser.
//! 2. When the user confirms, it calls `POST /v1/oauth/logout-requests/{id}/confirm`.
//! 3. If the answer has `redirect_to`, it sends the browser to this URL. If not, it shows its own
//!    text.
//!
//! Do not call step 2 without an action of the user. A different site can start a logout request.
//!
//! The end of the session also stops its grants, but not a grant with `offline_access`.
//!
//! # The consents
//!
//! A consent belongs to one user, one client and one resource. `GET /v1/oauth/consents` lists
//! the consents of the user, and `DELETE /v1/oauth/consents/{id}` removes one. A first-party
//! client has a consent only for `offline_access`. The removal also deletes the grants of the user
//! and the client for the resource. Thus their refresh tokens and opaque access tokens stop.
//!
//! # The tokens
//!
//! `POST /oauth2/token` has three grants: `authorization_code`, `refresh_token` and
//! `client_credentials`. The body is a form, and the errors have the form of RFC 6749. The client
//! authenticates with the method of its registration. The endpoint reads no cookie and no session.
//!
//! - An access token is a JWT for 5 minutes by default. A resource server verifies it with the
//!   module `resource` of `pqauth-jose`.
//! - If the client or the resource has the format `opaque`, the token is a random text with the
//!   prefix `pqa_`. A token for the issuer is always opaque.
//! - With `openid`, the client also gets an ID token. It is a JWT with the type `JWT`, and its
//!   audience is the client.
//! - A client with the refresh grant gets a refresh token. Each use gives a new one. A client can
//!   repeat a request one time in 10 seconds, for example after a network error.
//!
//! Without `offline_access`, a refresh token stops with the session of the user. With it, the
//! token lives 30 days from its issue, and the grant has a limit of 90 days.
//!
//! # Userinfo
//!
//! `GET` and `POST /oauth2/userinfo` give the claims of the user. The client sends an access token
//! for the issuer, with the scope `openid`, in the header `Authorization: Bearer`. The server
//! never reads a token from the query. The scopes `profile` and `email` add claims.
//!
//! # The discovery documents
//!
//! `/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server` have the same
//! content. If the issuer has a path, RFC 8414 puts the document at the root of the host, not
//! under the mount point. For example, the path for the mount point `/auth` is
//! `/.well-known/oauth-authorization-server/auth`. The application must send this one path to
//! pqauth. The documentation of each adapter shows how.
//!
//! # An MCP server
//!
//! An MCP server is a resource. An administrator creates it, or the application declares it at its
//! start (OAP-15):
//!
//! ```no_run
//! # async fn start(auth: pqauth_core::Auth) -> Result<(), pqauth_core::AuthError> {
//! use pqauth_oauth_provider::{AuthOAuthProvider as _, ResourceCreation};
//!
//! let mut notes = ResourceCreation::new("https://mcp.example.com/mcp", "Notes");
//! notes.scopes = vec![String::from("notes:read")];
//! auth.oauth_provider().declare_resource(&notes).await?;
//! # Ok(())
//! # }
//! ```
//!
//! The MCP server serves the metadata of the resource on its own host, and it verifies each
//! request. The module `resource` of `pqauth-jose` does the two tasks.
//!
//! If the resource has the same scheme, host and port as the base URL, pqauth also gives its
//! metadata. RFC 9728 puts the document at the root of the host. For example, the path for the
//! resource `/mcp` is `/.well-known/oauth-protected-resource/mcp`. The application must send this
//! path to pqauth.
//!
//! # Introspection
//!
//! A resource server sends a token to `POST /oauth2/introspect`, and it gets the state of the
//! token (RFC 7662). Use it for opaque tokens. The resource server must be a confidential client
//! with its resource in the list of the client and with the client credentials grant. We recommend
//! that it has no other grant. A client without the client credentials grant sees only its own
//! tokens. A token that the client cannot see gives only `{"active": false}`.
//!
//! # The revocation
//!
//! A client sends a token to `POST /oauth2/revoke` (RFC 7009). A refresh token stops its grant and
//! all opaque tokens of the grant, and the audit log has the event `oauth_grant_revoked`. An
//! opaque access token stops alone. The server cannot revoke a JWT.
//!
//! These events revoke all grants of a user: a change or a reset of the password, a change of the
//! address, a deletion, a ban, a deny of a sign-in, and the end of all sessions by an
//! administrator. The application can do the same with
//! [`OAuthProvider::revoke_user_grants`]. A JWT access token operates until its expiry.
//!
//! A client that uses an old refresh token again revokes the grant, because two persons can have
//! the token. The audit log then has the event `refresh_token_reused`. Such an event can show a
//! stolen token. It can also show a client that does not store the new token.
//!
//! The maintenance call deletes the expired tokens and the grants that ended.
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

mod access;
mod api;
mod authenticate;
mod authorize;
mod clients;
mod config;
mod consents;
mod discovery;
mod feature;
mod flow;
mod grants;
mod hint;
mod interaction;
mod introspection;
mod issue;
mod logout;
mod page;
mod resources;
mod revocation;
pub mod store;
mod support;
mod token;
mod token_revocation;
mod types;
#[doc(hidden)]
pub mod uri;
mod userinfo;
mod values;

pub use api::{
    AuthOAuthProvider, ClientChanges, ClientCreation, OAuthProvider, PageQuery, ResourceChanges,
    ResourceCreation,
};
pub use config::OAuthProviderConfig;
pub use feature::{
    Authorize, AuthorizeForm, ChangeClient, ChangeResource, ConfirmLogoutRequest, ContinueRequest,
    CreateClient, CreateResource, DecideRequest, DeleteClient, DeleteConsent, DeleteResource,
    EndSession, EndSessionForm, GetClient, GetLogoutRequest, GetRequest, GetResource, Introspect,
    ListClients, ListConsents, ListResources, OAuthProviderFeature, OpenIdConfiguration,
    PathResourceMetadata, ResourceMetadata, Revoke, RootServerMetadata, RotateClientSecret,
    ServerMetadata, Token, UserInfo, UserInfoForm,
};
pub use store::{ClientAuthMethod, ConsentPolicy, GrantType, SubjectType, TokenFormat};
pub use types::{
    AuthorizeInput, Change, ChangeClientInput, ChangeResourceInput, ClientList, ClientOutput,
    ClientSecret, ConsentList, ConsentOutput, CreateClientInput, CreateResourceInput,
    CreatedClient, DecisionInput, EndSessionInput, Given, IdInput, InteractionOutput,
    InteractionStatus, Limit, ListInput, LogoutOutput, LogoutRequestOutput,
    OAuthIntrospectionOutput, OAuthMetadataInput, OAuthMetadataOutput, OAuthResourceMetadataInput,
    OAuthResourceMetadataOutput, OAuthRevocationOutput, OAuthTokenInput, OAuthTokenOutput,
    OAuthTokenReference, OAuthUserInfoInput, OAuthUserInfoOutput, Param, RedirectUrl,
    RequestOutput, ResourceList, ResourceOutput, RotatedSecret,
};
