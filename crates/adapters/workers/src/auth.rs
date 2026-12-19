//! The function that makes the `Auth` value (ADP-5).

use std::error::Error;

use pqauth_core::{Auth, AuthBuilder, BaseUrl, NoBaseUrl, NoStore, Store, WithStore};
use worker::{Context, Env};

use crate::{FetchClient, WorkersRuntime};

/// Makes the [`Auth`] value for one request.
///
/// `configure` gets a builder that has the ports of the runtime ([`WorkersRuntime`]) and the HTTP
/// client ([`FetchClient`]). It must add the base URL, the key ring, the store and the features.
/// It can replace the HTTP client.
///
/// Call this function for each request. Do not keep the value in a `static`, because the spawner
/// has the context of the request.
///
/// # Errors
///
/// Gives the error of `configure`, or the configuration problems that the build finds. A
/// [`worker::Error`] of `configure` stays the same. A different error becomes a text.
pub fn auth<T: Store>(
    _env: &Env,
    context: &Context,
    configure: impl FnOnce(
        AuthBuilder<NoBaseUrl, NoStore>,
    ) -> Result<AuthBuilder<BaseUrl, WithStore<T>>, Box<dyn Error>>,
) -> worker::Result<Auth> {
    let builder = Auth::builder()
        .runtime(WorkersRuntime::new(context))
        .http_client(FetchClient::new());
    let builder = configure(builder).map_err(|error| match error.downcast() {
        Ok(error) => *error,
        Err(error) => worker::Error::RustError(error.to_string()),
    })?;
    let auth = builder.build();
    auth.map_err(|error| worker::Error::RustError(error.to_string()))
}
