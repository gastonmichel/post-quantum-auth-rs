//! The parser of an ID token and of the key set of a provider, and the checks of the claims
//! (OAC-2, OAC-10).
//!
//! [`ProviderKeys::from_json`] reads the key set. [`verify`] examines the token, then the
//! signature, then the claims. This module sends no request: the caller fetches the key set.
//! The module never logs or stores the token (OAC-6).

use core::fmt;
use core::time::Duration;

use pqauth_codec::base64url;
use pqauth_core::ports::{ForeignAlg, ForeignKey, ForeignVerifier};
use pqauth_core::session::Strength;
use pqauth_core::{AuthError, ErrorCode};
use pqauth_crypto::sig::{self, PasskeyAlgorithm};
use pqauth_crypto::{ct_eq, digest};
use pqauth_jose::parse_object;
use pqauth_types::Timestamp;
use serde_json::{Map, Value};

use crate::provider::{
    MICROSOFT_CONSUMERS, MICROSOFT_TEMPLATE, MicrosoftRule, is_tenant_id, microsoft_issuer,
};

/// A signature algorithm of an ID token (OAC-10).
///
/// The enum is closed. The provider definition gives the permitted algorithms. The header of
/// the token only selects one item of this list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdTokenAlg {
    /// Pure ML-DSA-44 with the empty context string (RFC 9964).
    MlDsa44,
    /// Pure ML-DSA-65 with the empty context string (RFC 9964).
    MlDsa65,
    /// Pure ML-DSA-87 with the empty context string (RFC 9964).
    MlDsa87,
    /// RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518, section 3.3).
    Rs256,
    /// RSASSA-PSS with SHA-256 (RFC 7518, section 3.5).
    Ps256,
    /// ECDSA with P-256 and SHA-256 (RFC 7518, section 3.4).
    Es256,
    /// `EdDSA` with Ed25519 (RFC 8037).
    EdDsa,
}

impl IdTokenAlg {
    /// Gives the algorithm of a registered name. The comparison is exact.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "ML-DSA-44" => Some(Self::MlDsa44),
            "ML-DSA-65" => Some(Self::MlDsa65),
            "ML-DSA-87" => Some(Self::MlDsa87),
            "RS256" => Some(Self::Rs256),
            "PS256" => Some(Self::Ps256),
            "ES256" => Some(Self::Es256),
            "EdDSA" => Some(Self::EdDsa),
            _ => None,
        }
    }

    /// Gives the strength class of a correct signature (SES-4).
    #[must_use]
    pub const fn strength(self) -> Strength {
        match self {
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => Strength::PostQuantum,
            Self::Rs256 | Self::Ps256 | Self::Es256 | Self::EdDsa => Strength::Classical,
        }
    }
}

/// The check of OAC-10 that refused a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Check {
    /// The token is longer than 16 KiB.
    TooLarge,
    /// The token is not a compact JWS with three parts, or the header is not a JSON object
    /// with no duplicate member name.
    Malformed,
    /// The algorithm is not in the list of the provider.
    Algorithm,
    /// The algorithm is classical, and the application gave no verifier for it (CRY-14).
    NoVerifier,
    /// The header has `crit`.
    Critical,
    /// The `typ` of the header is not `JWT`.
    Type,
    /// More than one key of the set fits the token.
    AmbiguousKey,
    /// The signature is not correct.
    Signature,
    /// The payload is not a JSON object with no duplicate member name.
    Claims,
    /// The `iss` claim is not the issuer of the provider.
    Issuer,
    /// The `aud` claim is not one text or a list of texts, does not contain the client
    /// identifier, or contains a client identifier that the application does not permit.
    Audience,
    /// The `azp` claim is missing for an `aud` with more than one value, or it is not a
    /// permitted client identifier.
    AuthorizedParty,
    /// The `exp` claim or the `iat` claim is missing, or a time is not an integer that is not
    /// negative.
    Time,
    /// The token is expired, also with the clock skew.
    Expired,
    /// The `iat` claim is in the future, also with the clock skew.
    IssuedInFuture,
    /// The `iat` claim is older than the maximum age, also with the clock skew.
    TooOld,
    /// The `nbf` claim is in the future, also with the clock skew.
    NotYetValid,
    /// The `nonce` claim is missing or is not the nonce of the flow.
    Nonce,
    /// The `sub` claim is not 1 to 255 ASCII characters.
    Subject,
    /// The `tid` claim of a Microsoft token is missing, is not a GUID in lowercase letters,
    /// or is not permitted (OAC-13).
    Tenant,
}

impl Check {
    /// Gives the detail for the developer. The text has no data of the token.
    #[must_use]
    pub const fn detail(self) -> &'static str {
        match self {
            Self::TooLarge => "the ID token is longer than 16 KiB",
            Self::Malformed => "the ID token is not a compact JWS",
            Self::Algorithm => "the algorithm of the ID token is not permitted",
            Self::NoVerifier => "the algorithm of the ID token needs the classical verifier",
            Self::Critical => "the header of the ID token has crit",
            Self::Type => "the typ of the ID token is not JWT",
            Self::AmbiguousKey => "more than one key fits the ID token",
            Self::Signature => "the signature of the ID token is not correct",
            Self::Claims => "the payload of the ID token is not a JSON object",
            Self::Issuer => "the iss of the ID token is not the issuer of the provider",
            Self::Audience => "the aud of the ID token is not the client or a permitted client",
            Self::AuthorizedParty => "the azp of the ID token is missing or not permitted",
            Self::Time => "a time of the ID token is missing or is not correct",
            Self::Expired => "the ID token is expired",
            Self::IssuedInFuture => "the iat of the ID token is in the future",
            Self::TooOld => "the iat of the ID token is older than the maximum age",
            Self::NotYetValid => "the nbf of the ID token is in the future",
            Self::Nonce => "the nonce of the ID token is not the nonce of the flow",
            Self::Subject => "the sub of the ID token is not 1 to 255 ASCII characters",
            Self::Tenant => "the tid of the ID token is missing, not correct or not permitted",
        }
    }
}

/// Why [`verify`] refused a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdTokenError {
    /// No key of the set fits the token. The caller can fetch the key set again one time
    /// (OAC-3).
    NoKeyFits,
    /// The token is not correct.
    Invalid(Check),
}

impl IdTokenError {
    /// Gives the detail for the developer. The text has no data of the token.
    #[must_use]
    pub const fn detail(self) -> &'static str {
        match self {
            Self::NoKeyFits => "no key of the provider fits the ID token",
            Self::Invalid(check) => check.detail(),
        }
    }
}

impl From<IdTokenError> for AuthError {
    /// Each failure is `invalid_token` (OAC-10).
    fn from(error: IdTokenError) -> Self {
        Self::new(ErrorCode::InvalidToken).with_detail(error.detail())
    }
}

/// The clock skew for `exp`, `iat` and `nbf` (OAC-10).
pub const CLOCK_SKEW: Duration = Duration::from_secs(60);

/// The expected values of an ID token (OAC-10).
///
/// The `Debug` form does not show the nonce.
#[non_exhaustive]
pub struct Expected<'a> {
    /// The algorithms of the provider definition.
    pub algorithms: &'a [IdTokenAlg],
    /// The issuer of the provider definition. The `iss` claim is exactly this text.
    pub issuer: &'a str,
    /// The client identifier. The `aud` claim contains it.
    pub client_id: &'a str,
    /// The other client identifiers that the application permits in `aud` and in `azp`, for
    /// example the client of a native application. The client identifier is always permitted.
    pub permitted_clients: &'a [&'a str],
    /// The nonce of the flow.
    pub nonce: &'a str,
    /// The maximum age of `iat`. It is 10 minutes in the redirect flow.
    pub max_age: Duration,
    /// The time of the check, from the clock port.
    pub now: Timestamp,
    /// `true` if `aud` can contain a permitted client identifier in place of the client
    /// identifier (OAC-14). The default is `false`. Only the sign-in with an ID token from the
    /// client sets it. In the redirect flow, `aud` always contains the client identifier.
    pub any_client_in_aud: bool,
    /// The rules of Microsoft (OAC-13). Only a Microsoft definition sets them.
    pub(crate) microsoft: Option<MicrosoftRule>,
}

impl<'a> Expected<'a> {
    /// Sets the rules of Microsoft (OAC-13).
    #[must_use]
    pub(crate) fn with_microsoft(mut self, microsoft: Option<MicrosoftRule>) -> Self {
        self.microsoft = microsoft;
        self
    }

    /// Makes the expected values. No other client identifier is permitted in `aud` or in `azp`.
    #[must_use]
    pub fn new(
        algorithms: &'a [IdTokenAlg],
        issuer: &'a str,
        client_id: &'a str,
        nonce: &'a str,
        max_age: Duration,
        now: Timestamp,
    ) -> Self {
        Self {
            algorithms,
            issuer,
            client_id,
            permitted_clients: &[],
            nonce,
            max_age,
            now,
            any_client_in_aud: false,
            microsoft: None,
        }
    }

    /// Permits an `aud` that contains a permitted client identifier and not the client
    /// identifier (OAC-14). Each value of `aud` and `azp` must still be a permitted client
    /// identifier or the client identifier.
    #[must_use]
    pub fn with_any_client_in_aud(mut self) -> Self {
        self.any_client_in_aud = true;
        self
    }

    /// Sets the other client identifiers that the application permits in `aud` and in `azp`.
    #[must_use]
    pub fn with_permitted_clients(mut self, permitted_clients: &'a [&'a str]) -> Self {
        self.permitted_clients = permitted_clients;
        self
    }
}

impl fmt::Debug for Expected<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Expected")
            .field("algorithms", &self.algorithms)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("permitted_clients", &self.permitted_clients)
            .field("nonce", &"[REDACTED]")
            .field("max_age", &self.max_age)
            .field("now", &self.now)
            .field("any_client_in_aud", &self.any_client_in_aud)
            .field("microsoft", &self.microsoft)
            .finish()
    }
}

/// The maximum length of an ID token, in bytes (OAC-10).
pub const MAX_TOKEN_LEN: usize = 16 * 1024;

/// The maximum length of a key set, in bytes (OAC-10).
pub const MAX_KEY_SET_LEN: usize = 256 * 1024;

/// The maximum count of keys in a key set (OAC-10).
pub const MAX_KEYS: usize = 100;

/// The members of a private key or of a symmetric key (RFC 7518, section 6, RFC 9964). A key
/// with one of them is ignored.
const PRIVATE_MEMBERS: [&str; 9] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];

/// The public part of a key.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Material {
    /// An ML-DSA public key of the parameter set of the `alg` of the key.
    MlDsa(Vec<u8>),
    /// An RSA key: the modulus and the exponent, big-endian.
    Rsa { n: Vec<u8>, e: Vec<u8> },
    /// A P-256 point.
    P256 { x: [u8; 32], y: [u8; 32] },
    /// An Ed25519 public key.
    Ed25519([u8; 32]),
}

impl Material {
    /// Gives `true` if the key type can verify `alg`.
    fn is_for(&self, alg: IdTokenAlg) -> bool {
        matches!(
            (self, alg),
            (
                Self::MlDsa(_),
                IdTokenAlg::MlDsa44 | IdTokenAlg::MlDsa65 | IdTokenAlg::MlDsa87
            ) | (Self::Rsa { .. }, IdTokenAlg::Rs256 | IdTokenAlg::Ps256)
                | (Self::P256 { .. }, IdTokenAlg::Es256)
                | (Self::Ed25519(_), IdTokenAlg::EdDsa)
        )
    }

    /// Gives the key in the form of the port.
    fn foreign(&self) -> Option<ForeignKey<'_>> {
        match self {
            Self::MlDsa(_) => None,
            Self::Rsa { n, e } => Some(ForeignKey::Rsa { n, e }),
            Self::P256 { x, y } => Some(ForeignKey::P256 { x, y }),
            Self::Ed25519(x) => Some(ForeignKey::Ed25519(x)),
        }
    }
}

/// The member `issuer` of a key. Only the Microsoft rules read it (OAC-13).
#[derive(Debug, Clone, PartialEq, Eq)]
enum KeyIssuer {
    Absent,
    Text(String),
    /// A value that is not a text.
    Other,
}

/// One key of a key set that pqauth can use.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProviderKey {
    kid: Option<String>,
    /// The `alg` of the key. The key is only for this algorithm.
    alg: Option<IdTokenAlg>,
    material: Material,
    issuer: KeyIssuer,
}

impl ProviderKey {
    /// Gives `true` if the key can verify `alg`.
    fn fits(&self, alg: IdTokenAlg) -> bool {
        self.alg.is_none_or(|own| own == alg) && self.material.is_for(alg)
    }
}

/// The key set of a provider (OAC-10). It holds only the keys that pqauth can use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProviderKeys {
    keys: Vec<ProviderKey>,
}

/// Why [`ProviderKeys::from_json`] refused a key set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeySetError {
    /// The key set is longer than 256 KiB.
    TooLarge,
    /// The text is not a JSON object with no duplicate member name and with a `keys` array.
    Malformed,
    /// The key set has more than 100 keys.
    TooManyKeys,
}

impl fmt::Display for KeySetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "the key set is longer than 256 KiB",
            Self::Malformed => "the key set is not a JSON object with a keys array",
            Self::TooManyKeys => "the key set has more than 100 keys",
        })
    }
}

impl std::error::Error for KeySetError {}

impl ProviderKeys {
    /// Reads a key set (RFC 7517, section 5).
    ///
    /// The function ignores a key that pqauth cannot use: a key of a different type, a key
    /// for encryption, and a key with a private member (OAC-10). Thus one such key does not
    /// stop the sign-in.
    ///
    /// # Errors
    ///
    /// [`KeySetError`] for a key set that is too large, that is not correct JSON, or that has
    /// too many keys.
    pub fn from_json(bytes: &[u8]) -> Result<Self, KeySetError> {
        if bytes.len() > MAX_KEY_SET_LEN {
            return Err(KeySetError::TooLarge);
        }
        let object = parse_object(bytes).map_err(|_| KeySetError::Malformed)?;
        let items = object
            .get("keys")
            .and_then(Value::as_array)
            .ok_or(KeySetError::Malformed)?;
        if items.len() > MAX_KEYS {
            return Err(KeySetError::TooManyKeys);
        }
        let keys = items.iter().filter_map(parse_key).collect();
        Ok(Self { keys })
    }

    /// Gives the count of the keys that pqauth can use.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Gives `true` if the set has no key that pqauth can use.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// Reads one key. Gives `None` for a key that pqauth cannot use.
fn parse_key(item: &Value) -> Option<ProviderKey> {
    let object = item.as_object()?;
    let text = |name: &str| object.get(name).and_then(Value::as_str);
    let bytes = |name: &str| text(name).and_then(|value| base64url::decode(value).ok());
    if PRIVATE_MEMBERS
        .iter()
        .any(|name| object.contains_key(*name))
    {
        return None;
    }
    if object.contains_key("use") && text("use") != Some("sig") {
        return None;
    }
    // A key with `key_ops` is only for these operations (RFC 7517, section 4.3). The value is
    // a list of different texts with `verify`, and `sign` is the only other text (OAC-10).
    // Thus only three lists are correct.
    let for_verify = |ops: &Value| {
        ops.as_array().is_some_and(|ops| {
            let texts: Vec<Option<&str>> = ops.iter().map(Value::as_str).collect();
            matches!(
                texts.as_slice(),
                [Some("verify")] | [Some("verify"), Some("sign")] | [Some("sign"), Some("verify")]
            )
        })
    };
    if object.get("key_ops").is_some_and(|ops| !for_verify(ops)) {
        return None;
    }
    let kid = match object.get("kid") {
        None => None,
        Some(Value::String(kid)) => Some(kid.clone()),
        Some(_) => return None,
    };
    let alg = match object.get("alg") {
        None => None,
        Some(alg) => Some(IdTokenAlg::from_name(alg.as_str()?)?),
    };
    let material = match (text("kty")?, text("crv")) {
        ("AKP", _) => {
            let public_key = bytes("pub")?;
            (Some(public_key.len()) == alg.and_then(ml_dsa_key_len))
                .then_some(Material::MlDsa(public_key))?
        }
        ("RSA", _) => Material::Rsa {
            n: bytes("n")?,
            e: bytes("e")?,
        },
        ("EC", Some("P-256")) => Material::P256 {
            x: bytes("x")?.try_into().ok()?,
            y: bytes("y")?.try_into().ok()?,
        },
        ("OKP", Some("Ed25519")) => Material::Ed25519(bytes("x")?.try_into().ok()?),
        _ => return None,
    };
    if alg.is_some_and(|alg| !material.is_for(alg)) {
        return None;
    }
    let issuer = match object.get("issuer") {
        None => KeyIssuer::Absent,
        Some(Value::String(issuer)) => KeyIssuer::Text(issuer.clone()),
        Some(_) => KeyIssuer::Other,
    };
    Some(ProviderKey {
        kid,
        alg,
        material,
        issuer,
    })
}

/// Gives `true` if the member `issuer` of `key` permits the token (OAC-13). Only the
/// Microsoft rules read the member: a key with it fits only the template or exactly the `iss`
/// of the token. For each other provider, the member has no effect.
fn issuer_fits(key: &ProviderKey, expected: &Expected<'_>, iss: Option<&str>) -> bool {
    expected.microsoft.is_none()
        || match &key.issuer {
            KeyIssuer::Absent => true,
            KeyIssuer::Text(issuer) => issuer == MICROSOFT_TEMPLATE || Some(issuer.as_str()) == iss,
            KeyIssuer::Other => false,
        }
}

/// Gives the length of a public key of an ML-DSA algorithm (FIPS 204).
fn ml_dsa_key_len(alg: IdTokenAlg) -> Option<usize> {
    match alg {
        IdTokenAlg::MlDsa44 => Some(1312),
        IdTokenAlg::MlDsa65 => Some(1952),
        IdTokenAlg::MlDsa87 => Some(2592),
        _ => None,
    }
}

/// An ID token with a correct signature and correct claims.
#[derive(Clone)]
pub struct VerifiedIdToken {
    alg: IdTokenAlg,
    subject: String,
    issued_at: u64,
    expires_at: u64,
    claims: Map<String, Value>,
}

impl VerifiedIdToken {
    /// Gives the algorithm of the signature.
    #[must_use]
    pub fn alg(&self) -> IdTokenAlg {
        self.alg
    }

    /// Gives the strength class of the signature (SES-4).
    #[must_use]
    pub fn strength(&self) -> Strength {
        self.alg.strength()
    }

    /// Gives the `sub` claim.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Gives the `iat` claim, in seconds since the Unix epoch.
    #[must_use]
    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }

    /// Gives the `exp` claim, in seconds since the Unix epoch.
    #[must_use]
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Gives all claims of the payload.
    #[must_use]
    pub fn claims(&self) -> &Map<String, Value> {
        &self.claims
    }
}

impl fmt::Debug for VerifiedIdToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedIdToken")
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

/// Verifies an ID token with a key of `keys` (OAC-10).
///
/// The function examines the token and its header, then the signature, then the claims.
/// pqauth verifies ML-DSA itself. For a classical algorithm, `classical` is the verifier of
/// `interop-classical-jose` that the application gives (CRY-14).
///
/// # Errors
///
/// [`IdTokenError::NoKeyFits`] if no key of the set fits the token. [`IdTokenError::Invalid`]
/// for each other failure.
pub fn verify(
    token: &str,
    keys: &ProviderKeys,
    classical: Option<&dyn ForeignVerifier>,
    expected: &Expected<'_>,
) -> Result<VerifiedIdToken, IdTokenError> {
    let invalid = IdTokenError::Invalid;
    if token.len() > MAX_TOKEN_LEN {
        return Err(invalid(Check::TooLarge));
    }
    let mut parts = token.split('.');
    let (Some(header_text), Some(payload_text), Some(signature_text), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid(Check::Malformed));
    };
    let decode = |text: &str| base64url::decode(text).map_err(|_| invalid(Check::Malformed));
    let header = parse_object(&decode(header_text)?).map_err(|_| invalid(Check::Malformed))?;
    let payload = decode(payload_text)?;
    let signature = decode(signature_text)?;

    // The algorithm comes from the list of the provider. The header only selects one item.
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .and_then(IdTokenAlg::from_name)
        .filter(|alg| expected.algorithms.contains(alg))
        .ok_or(invalid(Check::Algorithm))?;
    let foreign = match foreign_alg(alg) {
        None => None,
        Some(foreign_alg) => {
            let verifier = classical
                .filter(|verifier| verifier.supports(foreign_alg))
                .ok_or(invalid(Check::NoVerifier))?;
            Some((verifier, foreign_alg))
        }
    };
    if header.contains_key("crit") {
        return Err(invalid(Check::Critical));
    }
    if header.get("typ").is_some_and(|typ| typ != "JWT") {
        return Err(invalid(Check::Type));
    }
    // pqauth ignores jwk, jku, x5u and x5c: the key comes only from the key set.
    let kid = match header.get("kid") {
        None => None,
        Some(Value::String(kid)) => Some(kid.as_str()),
        Some(_) => return Err(invalid(Check::Malformed)),
    };
    // A classical key that the verifier refuses does not fit, for example an RSA key of
    // 1,024 bits. The verifier examines only a key that fits in kid, alg and type.
    let accepted = |key: &ProviderKey| match foreign {
        None => true,
        Some((verifier, foreign_alg)) => key
            .material
            .foreign()
            .is_some_and(|key| verifier.check_key(foreign_alg, &key).is_ok()),
    };
    // OAC-13: for Microsoft, the `iss` of the token selects the key too. The claims are
    // examined after the signature.
    let claimed_issuer = expected
        .microsoft
        .and_then(|_| parse_object(&payload).ok())
        .and_then(|claims| claims.get("iss")?.as_str().map(str::to_owned));
    let mut fitting = keys.keys.iter().filter(|key| {
        key.fits(alg)
            && kid.is_none_or(|kid| key.kid.as_deref() == Some(kid))
            && issuer_fits(key, expected, claimed_issuer.as_deref())
            && accepted(key)
    });
    let key = fitting.next().ok_or(IdTokenError::NoKeyFits)?;
    if fitting.next().is_some() {
        return Err(invalid(Check::AmbiguousKey));
    }

    // The signing input is the first two parts of the token, with the dot.
    let signing_input = token
        .get(..header_text.len() + 1 + payload_text.len())
        .ok_or(invalid(Check::Malformed))?
        .as_bytes();
    let verified = match (foreign, &key.material) {
        (Some((verifier, foreign_alg)), material) => material.foreign().is_some_and(|key| {
            verifier
                .verify(foreign_alg, &key, signing_input, &signature)
                .is_ok()
        }),
        (None, Material::MlDsa(public_key)) => ml_dsa_set(alg)
            .is_some_and(|set| sig::verify_jws(set, public_key, signing_input, &signature).is_ok()),
        (None, _) => false,
    };
    if !verified {
        return Err(invalid(Check::Signature));
    }

    let claims = parse_object(&payload).map_err(|_| invalid(Check::Claims))?;
    check_claims(&claims, expected)?;
    let subject = claims
        .get("sub")
        .and_then(Value::as_str)
        .ok_or(invalid(Check::Subject))?
        .to_owned();
    Ok(VerifiedIdToken {
        alg,
        subject,
        issued_at: time(&claims, "iat")?.ok_or(invalid(Check::Time))?,
        expires_at: time(&claims, "exp")?.ok_or(invalid(Check::Time))?,
        claims,
    })
}

/// Examines the claims of a token with a correct signature (OAC-10).
fn check_claims(claims: &Map<String, Value>, expected: &Expected<'_>) -> Result<(), IdTokenError> {
    let invalid = IdTokenError::Invalid;
    let text = |name: &str| claims.get(name).and_then(Value::as_str);

    match expected.microsoft {
        None => {
            if text("iss") != Some(expected.issuer) {
                return Err(invalid(Check::Issuer));
            }
        }
        Some(rule) => check_tenant(claims, rule, expected.issuer)?,
    }
    // `aud` is one text or a list of texts. It contains the client identifier, and each other
    // value is a permitted client identifier (OpenID Connect Core, section 3.1.3.7).
    let audiences: Vec<Option<&str>> = match claims.get("aud") {
        Some(Value::Array(items)) => items.iter().map(Value::as_str).collect(),
        Some(item) => vec![item.as_str()],
        None => Vec::new(),
    };
    let permitted =
        |aud: &str| aud == expected.client_id || expected.permitted_clients.contains(&aud);
    // OAC-14: with the setting, a permitted client identifier is sufficient.
    let has_client = if expected.any_client_in_aud {
        !audiences.is_empty()
    } else {
        audiences.contains(&Some(expected.client_id))
    };
    if !has_client || !audiences.iter().all(|aud| aud.is_some_and(permitted)) {
        return Err(invalid(Check::Audience));
    }
    let azp_correct = match claims.get("azp") {
        None => audiences.len() <= 1,
        Some(azp) => azp.as_str().is_some_and(permitted),
    };
    if !azp_correct {
        return Err(invalid(Check::AuthorizedParty));
    }

    // The times are in seconds. A time before the Unix epoch is zero.
    let now = u64::try_from(expected.now.unix_micros().div_euclid(1_000_000)).unwrap_or(0);
    let skew = CLOCK_SKEW.as_secs();
    let expires_at = time(claims, "exp")?.ok_or(invalid(Check::Time))?;
    let issued_at = time(claims, "iat")?.ok_or(invalid(Check::Time))?;
    let not_before = time(claims, "nbf")?;
    if now >= expires_at.saturating_add(skew) {
        return Err(invalid(Check::Expired));
    }
    if issued_at > now.saturating_add(skew) {
        return Err(invalid(Check::IssuedInFuture));
    }
    if now
        > issued_at
            .saturating_add(expected.max_age.as_secs())
            .saturating_add(skew)
    {
        return Err(invalid(Check::TooOld));
    }
    if not_before.is_some_and(|nbf| nbf > now.saturating_add(skew)) {
        return Err(invalid(Check::NotYetValid));
    }

    // The digests have the same length. Thus the comparison takes the same time for a nonce
    // of a different length.
    let nonce = text("nonce").ok_or(invalid(Check::Nonce))?;
    if !ct_eq(
        &digest::sha256(nonce.as_bytes()),
        &digest::sha256(expected.nonce.as_bytes()),
    ) {
        return Err(invalid(Check::Nonce));
    }

    // OpenID Connect Core, section 2: at most 255 ASCII characters. A control character is
    // refused, because the subject goes into the database and the events.
    let subject = text("sub").ok_or(invalid(Check::Subject))?;
    if subject.is_empty()
        || subject.len() > 255
        || !subject
            .bytes()
            .all(|byte| byte.is_ascii() && !byte.is_ascii_control())
    {
        return Err(invalid(Check::Subject));
    }
    Ok(())
}

/// Examines the claims `tid` and `iss` of a Microsoft token (OAC-13). `tid` is a GUID in
/// lowercase letters, and `iss` is exactly the template with this `tid`. For one tenant, `iss`
/// is also exactly `issuer`. The group `organizations` refuses the tenant of the personal
/// accounts.
fn check_tenant(
    claims: &Map<String, Value>,
    rule: MicrosoftRule,
    issuer: &str,
) -> Result<(), IdTokenError> {
    let invalid = IdTokenError::Invalid;
    let tenant = claims
        .get("tid")
        .and_then(Value::as_str)
        .filter(|tenant| is_tenant_id(tenant))
        .ok_or(invalid(Check::Tenant))?;
    let iss = claims.get("iss").and_then(Value::as_str);
    if iss != Some(microsoft_issuer(tenant).as_str()) {
        return Err(invalid(Check::Issuer));
    }
    match rule {
        MicrosoftRule::Tenant | MicrosoftRule::Consumers if iss != Some(issuer) => {
            Err(invalid(Check::Issuer))
        }
        MicrosoftRule::Organizations if tenant == MICROSOFT_CONSUMERS => {
            Err(invalid(Check::Tenant))
        }
        _ => Ok(()),
    }
}

/// Gives the time claim `name`, or `None` if the claim is absent.
fn time(claims: &Map<String, Value>, name: &str) -> Result<Option<u64>, IdTokenError> {
    claims
        .get(name)
        .map(|value| value.as_u64().ok_or(IdTokenError::Invalid(Check::Time)))
        .transpose()
}

/// Gives the algorithm of the port for a classical algorithm, or `None` for ML-DSA.
pub(crate) fn foreign_alg(alg: IdTokenAlg) -> Option<ForeignAlg> {
    match alg {
        IdTokenAlg::MlDsa44 | IdTokenAlg::MlDsa65 | IdTokenAlg::MlDsa87 => None,
        IdTokenAlg::Rs256 => Some(ForeignAlg::Rs256),
        IdTokenAlg::Ps256 => Some(ForeignAlg::Ps256),
        // The 64-byte form of JOSE, not the DER form of WebAuthn (CRY-10).
        IdTokenAlg::Es256 => Some(ForeignAlg::Es256Jose),
        IdTokenAlg::EdDsa => Some(ForeignAlg::EdDsa),
    }
}

/// Gives the ML-DSA parameter set of an algorithm.
fn ml_dsa_set(alg: IdTokenAlg) -> Option<PasskeyAlgorithm> {
    match alg {
        IdTokenAlg::MlDsa44 => Some(PasskeyAlgorithm::MlDsa44),
        IdTokenAlg::MlDsa65 => Some(PasskeyAlgorithm::MlDsa65),
        IdTokenAlg::MlDsa87 => Some(PasskeyAlgorithm::MlDsa87),
        _ => None,
    }
}
