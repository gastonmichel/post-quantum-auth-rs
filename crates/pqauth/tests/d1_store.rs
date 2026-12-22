//! The compile tests of the builder methods with the D1 store (STO-2).
//!
//! D1 exists only in a Worker. Thus CI compiles this file for wasm32, and a native build of
//! it is empty. If a method does not accept a [`D1Store`], the file does not compile.
#![cfg(all(
    target_arch = "wasm32",
    feature = "d1",
    feature = "credentials",
    feature = "passwordless",
    feature = "two-factor",
    feature = "oauth-client",
    feature = "tokens",
    feature = "api-keys",
    feature = "organizations",
    feature = "admin",
    feature = "oauth-provider",
    feature = "passkeys"
))]

use pqauth::prelude::*;
use pqauth::store::d1::D1Store;
use pqauth::{AuthBuilder, BaseUrl, WithStore};

/// The builder of an application that gave a [`D1Store`] to the method `store`.
type Builder = AuthBuilder<BaseUrl, WithStore<D1Store>>;

#[test]
fn sto_2_the_method_credentials_accepts_the_d1_store() {
    let _: fn(Builder, pqauth::credentials::CredentialsConfig) -> Builder =
        CredentialsExt::credentials;
}

#[test]
fn sto_2_the_method_passwordless_accepts_the_d1_store() {
    let _: fn(Builder, pqauth::passwordless::PasswordlessConfig) -> Builder =
        PasswordlessExt::passwordless;
}

#[test]
fn sto_2_the_method_two_factor_accepts_the_d1_store() {
    let _: fn(Builder, pqauth::two_factor::TwoFactorConfig) -> Builder = TwoFactorExt::two_factor;
}

#[test]
fn sto_2_the_method_oauth_client_accepts_the_d1_store() {
    let _: fn(Builder, pqauth::oauth_client::OAuthClientConfig) -> Builder =
        OAuthClientExt::oauth_client;
}

#[test]
fn sto_2_the_method_tokens_accepts_the_d1_store() {
    let _: fn(Builder, pqauth::tokens::TokensConfig) -> Builder = TokensExt::tokens;
}

#[test]
fn sto_2_the_method_api_keys_accepts_the_d1_store() {
    let _: fn(Builder, pqauth::api_keys::ApiKeysConfig) -> Builder = ApiKeysExt::api_keys;
}

#[test]
fn sto_2_the_method_organizations_accepts_the_d1_store() {
    let _: fn(Builder, pqauth::organizations::OrganizationsConfig) -> Builder =
        OrganizationsExt::organizations;
}

#[test]
fn sto_2_the_method_admin_accepts_the_d1_store() {
    let _: fn(Builder, pqauth::admin::AdminConfig) -> Builder = AdminExt::admin;
}

#[test]
fn sto_2_the_method_oauth_provider_accepts_the_d1_store() {
    let _: fn(Builder, pqauth::oauth_provider::OAuthProviderConfig) -> Builder =
        OAuthProviderExt::oauth_provider;
}

#[test]
fn sto_2_the_method_passkeys_accepts_the_d1_store() {
    let _: fn(Builder, pqauth::passkeys::PasskeysConfig) -> Builder = PasskeysExt::passkeys;
}
