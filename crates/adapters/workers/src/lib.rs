//! The Cloudflare Workers adapter of pqauth (ADP-5).
//!
//! The crate has the function [`serve`], which gives a request to the service of `pqauth-http`,
//! and the function [`auth`], which makes the `Auth` value with the ports of the runtime. It also
//! has these ports: [`WorkersRuntime`] and [`FetchClient`]. The email transport for the
//! `send_email` binding is [`SendEmailTransport`]. The crate has code only on wasm32. A native
//! build has no items.
//!
//! ```text
//! #[event(fetch)]
//! async fn fetch(req: Request, env: Env, ctx: Context) -> Result<HttpResponse> {
//!     let auth = pqauth_workers::auth(&env, &ctx, |b| {
//!         Ok(b.base_url("https://app.example.com")?
//!             .keyring(root_keys(&env)?)
//!             .store(D1Store::new(env.d1("AUTH_DB")?))
//!             .key_value(counters(&env)?)
//!             .credentials(CredentialsConfig::default()))
//!     })?;
//!     let service = AuthService::builder(auth).mount("/auth").build();
//!     let service = service.map_err(|error| error.to_string())?;
//!     match req.path() {
//!         path if path.starts_with("/auth/") => pqauth_workers::serve(service, req).await,
//!         _ => app(service, req).await,
//!     }
//! }
//! ```
//!
//! The service gets the raw path of the request. No router removes the mount point, thus `mount`
//! must have it.
//!
//! `Request` is the type `worker::Request`. [`serve`] also accepts the type `HttpRequest` of the
//! `http` feature of the `worker` crate. We recommend `Request` for the fetch handler. With
//! `HttpRequest`, the `worker` crate converts the request before it calls the handler. If a header
//! value has a byte that is not ASCII, that conversion fails, and the client gets the status 500
//! (ADP-1).
//!
//! The `http` crate cannot hold some requests, for example a request with a control character in a
//! header value. For such a `Request`, [`serve`] answers with the status 400 and the problem
//! `malformed_request`. A request outside the mount point does not go through [`serve`]. The
//! application then gets the `worker::Request` with no change. If the application converts it with
//! [`IntoHttpRequest::into_http_request`], the conversion gives the error [`UnreadableRequest`].
//! Answer with the status 400 for this error. If the fetch handler gives the error back, the client
//! gets the status 500.
//!
//! `HttpResponse` is the response type of the `http` feature. An application that must have a
//! `worker::Response` converts it with `worker::Response::try_from`.
//!
//! Make the `Auth` value again for each request. Do not keep it in a `static`. The runtime refuses
//! a task of the spawner after the end of the request that gave the context.
//!
//! # The client address
//!
//! The client address is the address of the header `CF-Connecting-IP` (ADP-8). The adapter supports
//! one ingress: a request that comes from the internet to this Worker through the network of
//! Cloudflare. For such a request, the platform sets the header, and the client cannot set it.
//!
//! For each other ingress, the caller writes the header. Examples are a service binding, a
//! different Worker and a proxy of the application. The adapter cannot find the difference. Thus
//! the code that forwards a request to this Worker must do one of these steps:
//!
//! - Set `CF-Connecting-IP` to the address of the client that the code examined.
//! - Remove the header. Then the application can put a `PeerAddress` in the request extensions of
//!   the `HttpRequest`.
//!
//! If the code does not do this, a client can write its own address. The rate limits and the
//! records of a session then use a false address.
//!
//! A header with one valid address replaces a `PeerAddress` that the application set. The socket
//! address has the same effect in the other adapters. With no header and no `PeerAddress`, the
//! service answers with a problem.
//!
//! # The email transport for the `send_email` binding
//!
//! On Workers, we recommend this transport and not the REST connector for Cloudflare. The Worker
//! then holds no API token (ADP-19). Add the binding to the configuration of Wrangler:
//!
//! ```toml
//! [[send_email]]
//! name = "EMAIL"
//! ```
//!
//! Then make the transport from the `Env`, and give the mailer to the builder. If the binding is
//! absent, `new` gives an error.
//!
//! ```text
//! let sender = Sender::new("auth@example.com")?.with_name("Example")?;
//! let transport = SendEmailTransport::new(&env, "EMAIL", sender)?;
//! let builder = builder.mailer(EmailMailer::new(DefaultRenderer, transport));
//! ```
//!
//! The transport waits a maximum of 10 seconds for the binding. Then it gives a temporary error.
//! The binding cannot stop a send that started. Thus the send can complete after the limit, and a
//! retry can then send a second email.
//!
//! The tests of this transport use a fake of the binding. No test sends an email through the
//! service of Cloudflare.
//!
//! # The email connectors
//!
//! `fetch` does not give the address that it connects to. Thus [`FetchClient`] refuses the URL of
//! each email connector, until the application trusts the host of the provider (ADP-7). Give the
//! host to [`FetchClient::with_trusted_hosts`]. The documentation of each connector gives its host.
//!
//! # The session on the routes of the application
//!
//! Use the `AuthLayer` of `pqauth-http` (ADP-1). It operates with `HttpRequest`, and it puts the
//! session in the request extensions. Convert a `worker::Request` with
//! [`IntoHttpRequest::into_http_request`].
//!
//! # The metadata of the OAuth provider
//!
//! RFC 8414 puts the metadata of an issuer with a path at the root of the host, not under the
//! mount point. If you use the OAuth provider, also give this path to [`serve`] (OAP-13):
//! `/.well-known/oauth-authorization-server/auth`. The last part of the path is the mount point.
//!
//! If an OAuth resource is on the host of pqauth, also give its path to [`serve`]. RFC 9728 puts
//! the metadata of the resource `/mcp` at `/.well-known/oauth-protected-resource/mcp` (OAP-15).
//!
//! # Cross-origin requests
//!
//! This crate adds no CORS headers (API-5). If a web page on a different origin calls the routes,
//! the application must answer the `OPTIONS` requests, and it must add the headers to the response
//! of [`serve`]. Give the exact origins of your web pages. Do not permit all origins with
//! credentials. A web page of an attacker can then read the response of a signed-in user.
//!
//! # The cost of a password hash
//!
//! A Worker has no threads. Thus the password hash runs inline, and it uses the CPU time of the
//! request. The default on wasm32 is 19 MiB and 2 iterations (CRY-9). The paid CPU allowance of
//! Workers is necessary for it.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

#[cfg(any(target_arch = "wasm32", test))]
mod address;
#[cfg(target_arch = "wasm32")]
mod auth;
#[cfg(target_arch = "wasm32")]
mod client;
#[cfg(any(target_arch = "wasm32", test))]
mod outbound;
#[cfg(target_arch = "wasm32")]
mod runtime;
#[cfg(target_arch = "wasm32")]
mod send_email;
#[cfg(target_arch = "wasm32")]
mod serve;

#[cfg(target_arch = "wasm32")]
pub use crate::{
    auth::auth,
    client::FetchClient,
    runtime::WorkersRuntime,
    send_email::SendEmailTransport,
    serve::{IntoHttpRequest, UnreadableRequest, serve},
};
