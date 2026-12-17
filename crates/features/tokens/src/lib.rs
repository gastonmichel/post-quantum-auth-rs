//! ML-DSA tokens that a service verifies offline, and the keys that sign them (TOK-1, TOK-2,
//! TOK-5, CRY-4).
//!
//! Add the feature to the builder with [`TokensFeature::new`]. A client with a session gets a
//! token for one audience with `POST /v1/token`. A service gets the public keys with
//! `GET /v1/jwks` and verifies the token with `pqauth-jose`. Code of the application makes a
//! token for a service identity with [`Tokens::mint`].
//!
//! The `README.md` of this crate has the table of the libraries that can verify these tokens, and
//! two alternatives for a service that has no such library (TOK-4).
//!
//! # The methods and the assurance of a token
//!
//! The claim `amr` shows the methods of the session: `pwd` for a password, `otp` for a TOTP
//! code, and the name of the method in pqauth for each other method. For example, an email
//! code gives `email_code`.
//!
//! The claim `acr` has the assurance of the session, `1` or `2` (SES-4). These values are
//! levels of pqauth. They are not the authenticator assurance levels (AAL) of NIST SP 800-63B.
//! Do not read the value `2` as AAL2. AAL2 has more conditions, and a session with the value
//! `2` does not always satisfy them. To accept only some methods, examine `amr`.
//!
//! # The size of a token
//!
//! A signature of ML-DSA-65 has 3,309 bytes. Thus a token has approximately 5 KB (TOK-5). The
//! claims of the application make it larger. The command `auth keys list` of `pqauth-cli` and
//! the function [`Tokens::sample_token_len`] give the exact size for the active
//! configuration, without the claims of the [`ClaimsProvider`].
//!
//! A client sends the token in the header `Authorization`, and never in a cookie or a URL.
//! The header also has the 7 bytes of `Bearer `. Make sure that each proxy accepts a header
//! field of this size, and also the sum of all the headers. We read these default values in
//! the official documentation on 2026-12-15:
//!
//! | Proxy | Setting | Default value |
//! |---|---|---|
//! | [nginx][n] | `large_client_header_buffers` | 4 buffers of 8 KB. One header field must fit in one buffer. |
//! | [Apache HTTP Server][a] | `LimitRequestFieldSize` | 8,190 bytes for one header field. |
//! | [HAProxy][h] | `tune.bufsize` and `tune.maxrewrite` | 16,384 bytes for `tune.bufsize`. All the headers must fit in it, without the reserved space of `tune.maxrewrite`. |
//! | [Envoy][e] | `max_request_headers_kb` | 60 KiB for all the headers. |
//! | [Caddy][c] | `max_header_size` | 16 KiB for all the headers. |
//! | [AWS Application Load Balancer][l] | No setting. The limit is fixed. | 16 K for one header, and 64 K for all the headers. |
//! | [Cloudflare][f] | The page gives no setting. | 128 KB for all the headers. |
//!
//! Examine the values again for your version of the proxy. If the token has many claims,
//! increase the setting. Do not set a value that is lower than the size of the token and the
//! other headers. The proxy then refuses each request that has a token.
//!
//! For a request from a browser to the server of the application, we recommend the session
//! cookie. A token is for a service that must verify it offline.
//!
//! [n]: https://nginx.org/en/docs/http/ngx_http_core_module.html#large_client_header_buffers
//! [a]: https://httpd.apache.org/docs/2.4/mod/core.html#limitrequestfieldsize
//! [h]: https://docs.haproxy.org/3.2/configuration.html#3.2-tune.bufsize
//! [e]: https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/network/http_connection_manager/v3/http_connection_manager.proto
//! [c]: https://caddyserver.com/docs/caddyfile/options#max-header-size
//! [l]: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-limits.html
//! [f]: https://developers.cloudflare.com/fundamentals/reference/connection-limits/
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
mod claims;
mod config;
mod feature;
mod issue;
mod keys;
pub mod store;
mod support;

pub use api::{AuthTokens, SignToken, Tokens};
pub use claims::{ClaimsError, ClaimsProvider, ClaimsRequest, REGISTERED_CLAIMS};
#[doc(hidden)]
pub use claims::{acr, amr};
pub use config::{
    Audience, DEFAULT_LIFETIME, MAX_LIFETIME, MIN_LIFETIME, MIN_ROTATION_INTERVAL, TokensConfig,
};
pub use feature::TokensFeature;
pub use issue::{
    CreateToken, GetKeySet, GetWellKnownKeySet, KeySetOutput, TokenInput, TokenOutput,
};
pub use keys::{KEY_SET_LIFETIME, RETIRING_TIME};
pub use pqauth_core::keys::{SigningKeyInfo, SigningKeyState};

/// The `typ` of the token of `POST /v1/token` and of [`Tokens::mint`] (TOK-1, RFC 9068).
pub const ACCESS_TOKEN_TYPE: &str = "at+jwt";

/// The `typ` of an ID token of the OAuth provider (OAP-12).
///
/// This constant is not part of the supported API, as [`SignToken`].
#[doc(hidden)]
pub const ID_TOKEN_TYPE: &str = "JWT";

/// The verifier of the tokens, for a first-party feature that verifies its own tokens.
///
/// This export is not part of the supported API, as [`SignToken`].
#[doc(hidden)]
pub use pqauth_jose as jose;
