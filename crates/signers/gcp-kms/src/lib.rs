//! The signer of pqauth for an ML-DSA-65 key in Google Cloud KMS (CRY-13).
//!
//! [`GcpKmsSigner`] implements the [`Signer`] port with two calls of the REST API:
//! `getPublicKey` and `asymmetricSign`. The requests go through the [`HttpClient`] port. The
//! crate uses no Google SDK, and it operates on Cloudflare Workers.
//!
//! # The key
//!
//! The operator makes the key in Cloud KMS with the algorithm `PQ_SIGN_ML_DSA_65`. The
//! application puts the signer in the configuration of the tokens feature. Then the operator
//! registers the key with `auth keys add --kms <name>`, or the application calls
//! `auth.tokens().register_key(name)`.
//!
//! The name is the full name of one version of the key:
//!
//! ```text
//! projects/<project>/locations/<location>/keyRings/<key ring>/cryptoKeys/<key>/cryptoKeyVersions/<number>
//! ```
//!
//! The signer does not accept a project identifier that contains a domain, for example
//! `example.com:project`.
//!
//! The service account must have only the permissions
//! `cloudkms.cryptoKeyVersions.viewPublicKey` and `cloudkms.cryptoKeyVersions.useToSign`.
//!
//! # The access token
//!
//! The application supplies the access token through [`AccessTokenSource`]. pqauth does not
//! get tokens and does not read credential files. To exchange a service-account key for a
//! token, a client must sign with RSA, and pqauth never does this (POL-5). Thus the token comes
//! from workload identity, from the metadata server or from an SDK.
//!
//! If the application uses the official SDK, put a source such as this one in the application.
//! It uses `google-cloud-auth` 1.20. pqauth does not depend on this crate, and the build of
//! pqauth does not compile this example.
//!
//! ```ignore
//! use google_cloud_auth::credentials::AccessTokenCredentials;
//! use pqauth_core::ports::BoxFuture;
//! use pqauth_signer_gcp_kms::{AccessTokenError, AccessTokenSource};
//! use pqauth_types::Secret;
//!
//! struct SdkToken(AccessTokenCredentials);
//!
//! impl AccessTokenSource for SdkToken {
//!     fn access_token(&self) -> BoxFuture<'_, Result<Secret<String>, AccessTokenError>> {
//!         Box::pin(async {
//!             let sdk = self.0.access_token().await.map_err(|_| AccessTokenError)?;
//!             Ok(Secret::new(sdk.token))
//!         })
//!     }
//! }
//!
//! let credentials =
//!     google_cloud_auth::credentials::Builder::default().build_access_token_credentials()?;
//! let source = SdkToken(credentials);
//! ```
//!
//! # Errors and secrets
//!
//! - [`SignerError::Unavailable`]: a rate limit, a server error, a time limit, an access token
//!   that expired, or a token source that fails. The signer does not try again.
//! - [`SignerError::Refused`]: each other error. A message of more than 64 KiB is one of them.
//!
//! The crate writes nothing to a log, and no error contains text of the service. An
//! [`OutboundRequest`] contains the access token. Do not write a request to a log in your HTTP
//! client.
//!
//! No test used the real service (CRY-13). The server verifies each signature with the public
//! key in the database. Thus the signer does not use the CRC32C fields of the API.

use core::fmt;
use std::sync::Arc;

use pqauth_codec::base64;
use pqauth_core::ports::{
    BoxFuture, HttpClient, HttpClientError, MaybeSend, MaybeSync, OutboundMethod, OutboundRequest,
    UrlSource,
};
use pqauth_core::signer::{
    SigContext, SignInput, Signature, Signer, SignerError, SignerKey, VerifyingKey,
};
use pqauth_types::Secret;
use serde_json::{Value, json};

/// The public host of the service.
const HOST: &str = "cloudkms.googleapis.com";

/// The only algorithm that the signer accepts: pure ML-DSA-65 of a message (CRY-2).
const ALGORITHM: &str = "PQ_SIGN_ML_DSA_65";

/// The form of the public key: the raw bytes of FIPS 204.
const PUBLIC_KEY_FORMAT: &str = "NIST_PQC";

/// The length of an ML-DSA-65 signature, in bytes.
const SIGNATURE_LEN: usize = 3_309;

/// The longest message that the service accepts, in bytes.
const MAX_MESSAGE: usize = 64 * 1024;

/// Supplies the access token for Google Cloud (CRY-13). The application implements this trait.
///
/// The signer calls it one time for each request, and it keeps no token. Keep a token in the
/// source until it is almost at the end of its life.
///
/// ```
/// use pqauth_core::ports::BoxFuture;
/// use pqauth_signer_gcp_kms::{AccessTokenError, AccessTokenSource};
/// use pqauth_types::Secret;
///
/// struct FixedToken(Secret<String>);
///
/// impl AccessTokenSource for FixedToken {
///     fn access_token(&self) -> BoxFuture<'_, Result<Secret<String>, AccessTokenError>> {
///         Box::pin(async { Ok(Secret::new(self.0.expose_secret().clone())) })
///     }
/// }
/// ```
pub trait AccessTokenSource: MaybeSend + MaybeSync {
    /// Gives the access token of the subsequent request, with no `Bearer` before it.
    fn access_token(&self) -> BoxFuture<'_, Result<Secret<String>, AccessTokenError>>;
}

/// The source cannot supply an access token at this time.
///
/// The error has no details, because details can contain a secret. The signer returns
/// [`SignerError::Unavailable`] for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessTokenError;

impl fmt::Display for AccessTokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the source cannot supply a Google Cloud access token")
    }
}

impl std::error::Error for AccessTokenError {}

/// A value of the configuration of [`GcpKmsSigner`] is not valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// The host is not a DNS name in lowercase.
    Host,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Host => "the host is not a DNS name in lowercase",
        })
    }
}

impl std::error::Error for ConfigError {}

/// Signs with ML-DSA-65 keys that Google Cloud KMS holds (CRY-13).
///
/// The `Debug` form does not show an access token. The signer does not keep it.
pub struct GcpKmsSigner {
    http: Arc<dyn HttpClient>,
    tokens: Arc<dyn AccessTokenSource>,
    host: String,
}

impl GcpKmsSigner {
    /// Makes a signer.
    ///
    /// With `None`, the host is `cloudkms.googleapis.com`. Give a different host for a private
    /// endpoint. The host is a DNS name with no scheme, no port and no path. It comes from the
    /// configuration. Thus the HTTP client can connect to a private address (ADP-7).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Host`] if `host` is not a DNS name in lowercase.
    pub fn new(
        http: Arc<dyn HttpClient>,
        tokens: Arc<dyn AccessTokenSource>,
        host: Option<&str>,
    ) -> Result<Self, ConfigError> {
        let host = host.unwrap_or(HOST);
        if !is_dns_name(host) {
            return Err(ConfigError::Host);
        }
        Ok(Self {
            http,
            tokens,
            host: host.to_owned(),
        })
    }

    /// Sends one request for the key `name`, and gives the JSON of its answer. `path` is the
    /// text after the name. A request with a body is a POST.
    async fn call(
        &self,
        name: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, SignerError> {
        let token = self
            .tokens
            .access_token()
            .await
            .map_err(|AccessTokenError| SignerError::Unavailable)?;
        let token = token.expose_secret();
        if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(SignerError::Refused);
        }
        let mut headers = vec![(String::from("authorization"), format!("Bearer {token}"))];
        if body.is_some() {
            headers.push((
                String::from("content-type"),
                String::from("application/json"),
            ));
        }
        let request = OutboundRequest {
            method: body.map_or(OutboundMethod::Get, |_| OutboundMethod::Post),
            url: format!("https://{}/v1/{name}{path}", self.host),
            headers,
            body: body.map_or_else(Vec::new, |body| body.to_string().into_bytes()),
            url_source: UrlSource::Configuration,
        };
        let response = self.http.send(request).await.map_err(http_error)?;
        match response.status {
            200 => {}
            // The status 401 is an access token that expired. A later call gets a new token.
            401 | 408 | 429 | 500.. => return Err(SignerError::Unavailable),
            _ => return Err(SignerError::Refused),
        }
        let answer: Value =
            serde_json::from_slice(&response.body).map_err(|_| SignerError::Refused)?;
        let key = text(&answer, "name").and_then(after_project);
        if key.is_some() && key == after_project(name) {
            Ok(answer)
        } else {
            Err(SignerError::Refused)
        }
    }
}

impl fmt::Debug for GcpKmsSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcpKmsSigner")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

impl Signer for GcpKmsSigner {
    fn public_key<'a>(
        &'a self,
        key: SignerKey<'a>,
    ) -> BoxFuture<'a, Result<VerifyingKey, SignerError>> {
        Box::pin(async move {
            let name = key_name(key)?;
            let path = format!("/publicKey?publicKeyFormat={PUBLIC_KEY_FORMAT}");
            let answer = self.call(name, &path, None).await?;
            read_public_key(&answer).ok_or(SignerError::Refused)
        })
    }

    fn sign<'a>(
        &'a self,
        key: SignerKey<'a>,
        input: SignInput<'a>,
    ) -> BoxFuture<'a, Result<Signature, SignerError>> {
        Box::pin(async move {
            let name = key_name(key)?;
            // The service gives no field for the context string, and it uses the empty string.
            // The signer must refuse a new context that is not empty. A service key never signs
            // a WebAuthn assertion (CRY-8).
            match input.context() {
                SigContext::Jws => {}
                SigContext::WebAuthn => return Err(SignerError::Refused),
            }
            if input.message().len() > MAX_MESSAGE {
                return Err(SignerError::Refused);
            }
            let body = json!({"data": base64::encode(input.message())});
            let answer = self.call(name, ":asymmetricSign", Some(&body)).await?;
            let signature = text(&answer, "signature").ok_or(SignerError::Refused)?;
            let signature = base64::decode(signature).map_err(|_| SignerError::Refused)?;
            if signature.len() != SIGNATURE_LEN {
                return Err(SignerError::Refused);
            }
            Ok(Signature::from_bytes(&signature))
        })
    }
}

/// Gives the name of an external key, if it is the full name of a `cryptoKeyVersion`. The name
/// goes into the path of the URL. Thus each segment has only characters that cannot change
/// the path.
fn key_name(key: SignerKey<'_>) -> Result<&str, SignerError> {
    let SignerKey::External(name) = key else {
        return Err(SignerError::Refused);
    };
    let segments: Vec<&str> = name.split('/').collect();
    let [
        "projects",
        project,
        "locations",
        location,
        "keyRings",
        key_ring,
        "cryptoKeys",
        crypto_key,
        "cryptoKeyVersions",
        version,
    ] = segments.as_slice()
    else {
        return Err(SignerError::Refused);
    };
    let is_valid = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
    let names = [project, location, key_ring, crypto_key];
    if names
        .iter()
        .all(|text| !text.is_empty() && text.bytes().all(is_valid))
        && !version.is_empty()
        && version.bytes().all(|byte| byte.is_ascii_digit())
    {
        Ok(name)
    } else {
        Err(SignerError::Refused)
    }
}

/// Gives the part of a name after `projects/<project>/`. Google can give the number of a
/// project in place of its identifier (CRY-13). Thus the signer does not compare the project.
fn after_project(name: &str) -> Option<&str> {
    let (project, rest) = name.strip_prefix("projects/")?.split_once('/')?;
    (!project.is_empty()).then_some(rest)
}

/// Reads the answer of `getPublicKey`. Gives `None` for a key with a different algorithm, and
/// for a different form of the public key.
fn read_public_key(answer: &Value) -> Option<VerifyingKey> {
    if text(answer, "algorithm") != Some(ALGORITHM)
        || text(answer, "publicKeyFormat") != Some(PUBLIC_KEY_FORMAT)
    {
        return None;
    }
    let key = base64::decode(text(answer.get("publicKey")?, "data")?).ok()?;
    // `from_bytes` examines the length.
    VerifyingKey::from_bytes(&key).ok()
}

/// Gives the text in the field `name` of `value`.
fn text<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    value.get(name).and_then(Value::as_str)
}

/// Gives `true` for a name of 1 to 253 bytes with only DNS labels: 1 to 63 lowercase ASCII
/// letters, digits and hyphens, with no hyphen at the start or the end.
fn is_dns_name(text: &str) -> bool {
    let is_valid = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
    let is_label = |label: &str| {
        (1..=63).contains(&label.len())
            && label.bytes().all(is_valid)
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    text.len() <= 253 && text.split('.').all(is_label)
}

/// A later call can succeed after a timeout or a failure of the connection.
fn http_error(error: HttpClientError) -> SignerError {
    match error {
        HttpClientError::Timeout | HttpClientError::Transport => SignerError::Unavailable,
        _ => SignerError::Refused,
    }
}
