//! The `OAuth` 2.1 and `OpenID` Connect provider: the clients, the resources and their
//! management (OAP-11).
//!
//! This part has no endpoint under `/oauth2`. The endpoints come in the next parts.
//!
//! # The setup
//!
//! The builder must also have the tokens feature, because the provider signs with its keys and
//! has the same issuer. If not, `build` gives a configuration problem.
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
