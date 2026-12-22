//! The signer of pqauth for an ML-DSA-65 key in AWS KMS (CRY-13).
//!
//! [`AwsKmsSigner`] implements the [`Signer`] port with two calls of the KMS API:
//! `GetPublicKey` and `Sign`. The requests go through the [`HttpClient`] port, and
//! `pqauth-aws-sigv4` signs them. The crate uses no AWS SDK, and it operates on Cloudflare
//! Workers.
//!
//! # The key
//!
//! The operator makes the key in KMS: the key spec `ML_DSA_65` and the key usage
//! `SIGN_VERIFY`. The application puts the signer in the configuration of the tokens feature.
//! Then the operator registers the key with `auth keys add --kms <identifier>`, or the
//! application calls `auth.tokens().register_key(identifier)`.
//!
//! The identifier is a key identifier or a key ARN. The signer refuses an alias, because the
//! operator can move an alias to a different key.
//!
//! The credentials must have only the permissions `kms:GetPublicKey` and `kms:Sign`.
//!
//! # The credentials of the AWS SDK
//!
//! The application supplies the credentials through [`CredentialsSource`]. pqauth does not
//! depend on the AWS SDK. If the application uses the SDK, put a source such as this one in the
//! application. It uses `aws-credential-types` 1.4. The build of pqauth does not compile this
//! example.
//!
//! ```ignore
//! use aws_credential_types::provider::{ProvideCredentials, SharedCredentialsProvider};
//! use pqauth_core::ports::BoxFuture;
//! use pqauth_signer_aws_kms::{Credentials, CredentialsError, CredentialsSource};
//! use pqauth_types::Secret;
//!
//! struct SdkCredentials(SharedCredentialsProvider);
//!
//! impl CredentialsSource for SdkCredentials {
//!     fn credentials(&self) -> BoxFuture<'_, Result<Credentials, CredentialsError>> {
//!         Box::pin(async {
//!             let sdk = self.0.provide_credentials().await.map_err(|_| CredentialsError)?;
//!             let secret = Secret::new(sdk.secret_access_key().to_owned());
//!             let credentials = Credentials::new(sdk.access_key_id(), secret);
//!             Ok(match sdk.session_token() {
//!                 Some(token) => credentials.with_session_token(Secret::new(token.to_owned())),
//!                 None => credentials,
//!             })
//!         })
//!     }
//! }
//! ```
//!
//! The signer calls the source for each request. Thus use a provider that keeps the credentials
//! in a cache.
//!
//! # The input of a signature
//!
//! KMS accepts a raw message of 4,096 bytes as a maximum. For a longer message, the signer
//! calculates the 64-byte external mu of FIPS 204 and sends this value. The two forms give the
//! same signature scheme.
//!
//! # Errors and secrets
//!
//! - [`SignerError::Unavailable`]: a rate limit, a server error, a time limit, credentials that
//!   expired, or a credentials source that fails. The signer does not try again.
//! - [`SignerError::Refused`]: each other error.
//!
//! The crate writes nothing to a log, and no error contains text of the service. An
//! [`OutboundRequest`] can contain the session token. Do not write a request to a log in your
//! HTTP client.
//!
//! No test used the real service (CRY-13). The server verifies each signature with the public
//! key in the database. If KMS gives a different form of signature, the server issues no token.

use core::fmt;
use std::sync::Arc;

use pqauth_aws_sigv4::{Payload, Request, SigningParams, sign};
use pqauth_codec::base64;
use pqauth_core::ports::{
    BoxFuture, Clock, HttpClient, HttpClientError, MaybeSend, MaybeSync, OutboundMethod,
    OutboundRequest, OutboundResponse, UrlSource,
};
use pqauth_core::signer::{
    SigContext, SignInput, Signature, Signer, SignerError, SignerKey, VerifyingKey,
};
use pqauth_types::Timestamp;
use serde_json::{Value, json};

pub use pqauth_aws_sigv4::Credentials;

/// The path of each request.
const PATH: &str = "/";

/// The signing name of KMS.
const SERVICE: &str = "kms";

/// The only algorithm that the signer uses: pure ML-DSA with a raw message or an external mu.
const ALGORITHM: &str = "ML_DSA_SHAKE_256";

/// The key spec of the only suite of pqauth (CRY-2).
const KEY_SPEC: &str = "ML_DSA_65";

/// The length of an ML-DSA-65 signature, in bytes.
const SIGNATURE_LEN: usize = 3_309;

/// The longest raw message that KMS accepts, in bytes.
const MAX_RAW_MESSAGE: usize = 4_096;

/// The start of each `SubjectPublicKeyInfo` with an ML-DSA-65 key, in DER (RFC 9881). The
/// 1,952 bytes of the key follow. Thus no DER parser is necessary.
const PUBLIC_KEY_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];

/// The start of each region that has its endpoint in a domain other than `amazonaws.com`:
/// China, the isolated partitions and the European Sovereign Cloud.
const OTHER_DOMAINS: [&str; 4] = ["cn-", "us-iso", "eu-iso", "eusc-"];

/// The names of the errors that a later call can correct, with each status.
const TEMPORARY_ERRORS: [&str; 7] = [
    "ThrottlingException",
    "ExpiredTokenException",
    "ExpiredToken",
    "RequestTimeoutException",
    "DependencyTimeoutException",
    "KeyUnavailableException",
    "KMSInternalException",
];

/// Supplies the AWS credentials (CRY-13). The application implements this trait.
///
/// The signer calls it one time for each request, and it keeps no credentials. Thus the
/// source can give new temporary credentials with a session token at each call. Keep
/// temporary credentials in the source until they are almost at the end of their life.
///
/// This source gives the same credentials at each call:
///
/// ```
/// use pqauth_core::ports::BoxFuture;
/// use pqauth_signer_aws_kms::{Credentials, CredentialsError, CredentialsSource};
/// use pqauth_types::Secret;
///
/// struct FixedCredentials {
///     access_key_id: String,
///     secret_access_key: Secret<String>,
/// }
///
/// impl CredentialsSource for FixedCredentials {
///     fn credentials(&self) -> BoxFuture<'_, Result<Credentials, CredentialsError>> {
///         Box::pin(async {
///             Ok(Credentials::new(
///                 &self.access_key_id,
///                 Secret::new(self.secret_access_key.expose_secret().clone()),
///             ))
///         })
///     }
/// }
/// ```
pub trait CredentialsSource: MaybeSend + MaybeSync {
    /// Gives the credentials that sign the subsequent request.
    fn credentials(&self) -> BoxFuture<'_, Result<Credentials, CredentialsError>>;
}

/// The source cannot supply credentials at this time.
///
/// The error has no details, because details can contain a secret. The signer returns
/// [`SignerError::Unavailable`] for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialsError;

impl fmt::Display for CredentialsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the source cannot supply AWS credentials")
    }
}

impl std::error::Error for CredentialsError {}

/// A value of the configuration of [`AwsKmsSigner`] is not valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// The region is not one DNS label. Or its endpoint is not in `amazonaws.com`, and the
    /// configuration has no host.
    Region,
    /// The host is not a DNS name in lowercase.
    Host,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Region => {
                "the AWS region is not valid, or it has an endpoint in a different domain and \
                 the configuration has no host"
            }
            Self::Host => "the host is not a DNS name in lowercase",
        })
    }
}

impl std::error::Error for ConfigError {}

/// Signs with ML-DSA-65 keys that AWS KMS holds (CRY-13).
///
/// The `Debug` form does not show credentials. The signer does not keep them.
pub struct AwsKmsSigner {
    http: Arc<dyn HttpClient>,
    clock: Arc<dyn Clock>,
    credentials: Arc<dyn CredentialsSource>,
    region: String,
    host: String,
}

impl AwsKmsSigner {
    /// Makes a signer for the keys of one AWS region, for example `eu-west-1`.
    ///
    /// The time of each request signature comes from `clock`.
    ///
    /// With `None`, the host is `kms.<region>.amazonaws.com`. Give a different host for a
    /// private endpoint, for a FIPS endpoint, or for a region that has a different domain. The
    /// host is a DNS name with no scheme, no port and no path. It comes from the configuration.
    /// Thus the HTTP client can connect to a private address (ADP-7).
    ///
    /// # Errors
    ///
    /// - [`ConfigError::Region`] if `region` is not one DNS label of lowercase ASCII letters,
    ///   digits and hyphens.
    /// - [`ConfigError::Region`] if `host` is `None` and the endpoint of the region is not in
    ///   `amazonaws.com`. These are the regions of China, of the isolated partitions and of
    ///   the European Sovereign Cloud.
    /// - [`ConfigError::Host`] if `host` is not a DNS name in lowercase.
    pub fn new(
        http: Arc<dyn HttpClient>,
        clock: Arc<dyn Clock>,
        credentials: Arc<dyn CredentialsSource>,
        region: &str,
        host: Option<&str>,
    ) -> Result<Self, ConfigError> {
        if !is_dns_label(region) {
            return Err(ConfigError::Region);
        }
        let host = match host {
            Some(host) if is_dns_name(host) => host.to_owned(),
            Some(_) => return Err(ConfigError::Host),
            None if OTHER_DOMAINS.iter().any(|start| region.starts_with(start)) => {
                return Err(ConfigError::Region);
            }
            None => format!("kms.{region}.amazonaws.com"),
        };
        Ok(Self {
            http,
            clock,
            credentials,
            region: region.to_owned(),
            host,
        })
    }

    /// Sends one call of the KMS API, and gives the JSON of its answer.
    async fn call(&self, target: &str, body: &Value) -> Result<Value, SignerError> {
        let credentials = self
            .credentials
            .credentials()
            .await
            .map_err(|CredentialsError| SignerError::Unavailable)?;
        let request = self.request(target, body.to_string().into_bytes(), &credentials)?;
        let response = self.http.send(request).await.map_err(http_error)?;
        if response.status != 200 {
            return Err(service_error(&response));
        }
        serde_json::from_slice(&response.body).map_err(|_| SignerError::Refused)
    }

    /// Makes the signed request. An error here is [`SignerError::Refused`]: the clock or the
    /// credentials have a value that the signer cannot sign or send.
    fn request(
        &self,
        target: &str,
        body: Vec<u8>,
        credentials: &Credentials,
    ) -> Result<OutboundRequest, SignerError> {
        let own_headers = [
            ("host", self.host.as_str()),
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", target),
        ];
        let signed = sign(
            &Request {
                method: "POST",
                path: PATH,
                query: "",
                headers: &own_headers,
                payload: Payload::Bytes(&body),
            },
            &SigningParams {
                region: &self.region,
                service: SERVICE,
                time: now(&*self.clock).ok_or(SignerError::Refused)?,
                content_sha256_header: false,
            },
            credentials,
        )
        .map_err(|_| SignerError::Refused)?;
        // `pqauth-aws-sigv4` does not examine the access key identifier and the session token.
        let is_valid = |byte: u8| byte == b' ' || byte.is_ascii_graphic();
        if !signed.iter().all(|(_, value)| value.bytes().all(is_valid)) {
            return Err(SignerError::Refused);
        }
        Ok(OutboundRequest {
            method: OutboundMethod::Post,
            url: format!("https://{}{PATH}", self.host),
            headers: own_headers
                .into_iter()
                .chain(signed.iter())
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect(),
            body,
            url_source: UrlSource::Configuration,
        })
    }
}

impl fmt::Debug for AwsKmsSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsKmsSigner")
            .field("region", &self.region)
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

impl Signer for AwsKmsSigner {
    fn public_key<'a>(
        &'a self,
        key: SignerKey<'a>,
    ) -> BoxFuture<'a, Result<VerifyingKey, SignerError>> {
        Box::pin(async move {
            let request = json!({"KeyId": key_id(key)?});
            let answer = self.call("TrentService.GetPublicKey", &request).await?;
            read_public_key(&answer).ok_or(SignerError::Refused)
        })
    }

    fn sign<'a>(
        &'a self,
        key: SignerKey<'a>,
        input: SignInput<'a>,
    ) -> BoxFuture<'a, Result<Signature, SignerError>> {
        Box::pin(async move {
            let key = key_id(key)?;
            // KMS gives no field for the context string, and it uses the empty string. A new
            // context that is not empty must go through the external mu. A service key never
            // signs a WebAuthn assertion (CRY-8).
            match input.context() {
                SigContext::Jws => {}
                SigContext::WebAuthn => return Err(SignerError::Refused),
            }
            let (kind, message) = if input.message().len() <= MAX_RAW_MESSAGE {
                ("RAW", base64::encode(input.message()))
            } else {
                ("EXTERNAL_MU", base64::encode(&input.external_mu()?))
            };
            let request = json!({
                "KeyId": key,
                "Message": message,
                "MessageType": kind,
                "SigningAlgorithm": ALGORITHM,
            });
            let answer = self.call("TrentService.Sign", &request).await?;
            let signature = answer.get("Signature").and_then(Value::as_str);
            let signature = signature.ok_or(SignerError::Refused)?;
            let signature = base64::decode(signature).map_err(|_| SignerError::Refused)?;
            if signature.len() != SIGNATURE_LEN {
                return Err(SignerError::Refused);
            }
            Ok(Signature::from_bytes(&signature))
        })
    }
}

/// Gives the identifier of an external key, if it is a key identifier or a key ARN.
fn key_id(key: SignerKey<'_>) -> Result<&str, SignerError> {
    match key {
        SignerKey::External(name) if is_key_id(name) || is_key_arn(name) => Ok(name),
        _ => Err(SignerError::Refused),
    }
}

/// Gives `true` for a key identifier: ASCII letters, digits and hyphens. An alias has a `/`.
fn is_key_id(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// Gives `true` for `arn:<partition>:kms:<region>:<account>:key/<key identifier>`.
fn is_key_arn(text: &str) -> bool {
    let parts: Vec<&str> = text.split(':').collect();
    let ["arn", partition, "kms", region, account, resource] = parts.as_slice() else {
        return false;
    };
    (*partition == "aws" || partition.starts_with("aws-"))
        && is_dns_label(partition)
        && is_dns_label(region)
        && account.len() == 12
        && account.bytes().all(|byte| byte.is_ascii_digit())
        && resource.strip_prefix("key/").is_some_and(is_key_id)
}

/// Reads the answer of `GetPublicKey`. Gives `None` for a key that is not an ML-DSA-65 key for
/// signatures, and for a different form of the public key.
fn read_public_key(answer: &Value) -> Option<VerifyingKey> {
    let text = |name| answer.get(name).and_then(Value::as_str);
    let algorithms = answer.get("SigningAlgorithms")?.as_array()?;
    if text("KeySpec") != Some(KEY_SPEC)
        || text("KeyUsage") != Some("SIGN_VERIFY")
        || !algorithms.iter().any(|algorithm| algorithm == ALGORITHM)
    {
        return None;
    }
    let der = base64::decode(text("PublicKey")?).ok()?;
    // `from_bytes` examines the length.
    VerifyingKey::from_bytes(der.strip_prefix(&PUBLIC_KEY_PREFIX)?).ok()
}

/// Gives `true` for a label of 1 to 63 lowercase ASCII letters, digits and hyphens, with no
/// hyphen at its start or its end.
fn is_dns_label(text: &str) -> bool {
    let is_valid = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
    (1..=63).contains(&text.len())
        && text.bytes().all(is_valid)
        && !text.starts_with('-')
        && !text.ends_with('-')
}

/// Gives `true` for a name of 1 to 253 bytes with only DNS labels.
fn is_dns_name(text: &str) -> bool {
    text.len() <= 253 && text.split('.').all(is_dns_label)
}

/// Reads the time of a request signature from the clock port.
fn now(clock: &dyn Clock) -> Option<Timestamp> {
    Timestamp::from_unix_micros(i64::try_from(clock.now().as_micros()).ok()?).ok()
}

/// A later call can succeed after a timeout or a failure of the connection.
fn http_error(error: HttpClientError) -> SignerError {
    match error {
        HttpClientError::Timeout | HttpClientError::Transport => SignerError::Unavailable,
        _ => SignerError::Refused,
    }
}

/// Gives the error for an answer of KMS that is not a success.
fn service_error(response: &OutboundResponse) -> SignerError {
    let temporary = matches!(response.status, 408 | 429 | 500..)
        || error_type(response).is_some_and(|name| TEMPORARY_ERRORS.contains(&name.as_str()));
    if temporary {
        SignerError::Unavailable
    } else {
        SignerError::Refused
    }
}

/// Gives the name of the error in a response, with the rules of the AWS JSON 1.1 protocol.
/// The name is in the header `x-amzn-errortype`, or in the field `__type` or `code` of the
/// body. A namespace can come before the name with `#`, and a URL after it with `:`.
fn error_type(response: &OutboundResponse) -> Option<String> {
    let header = response
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("x-amzn-errortype"))
        .map(|(_, value)| value.clone());
    let value = header.or_else(|| {
        let body: Value = serde_json::from_slice(&response.body).ok()?;
        let field = body.get("__type").or_else(|| body.get("code"))?;
        field.as_str().map(str::to_owned)
    })?;
    let name = value.split(':').next()?;
    let name = name.split_once('#').map_or(name, |(_, name)| name);
    Some(name.trim().to_owned())
}
