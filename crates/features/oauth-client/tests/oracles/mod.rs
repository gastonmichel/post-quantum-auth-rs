//! The checks that the fuzz targets in `fuzz/` and the corpus test do on each input (QA-2,
//! OAC-10).
//!
//! Each function accepts any bytes. It panics only when a parser does not obey its contract.
//! Each check reads the input again without the code under test. The fuzz targets include this
//! file with a `#[path]` attribute. Thus the two uses have the same checks.
#![allow(
    dead_code,
    unreachable_pub,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use core::time::Duration;

use pqauth_codec::base64url;
use pqauth_core::ports::{ForeignAlg, ForeignKey, ForeignVerifier, Invalid};
use pqauth_oauth_client::id_token::{
    self, Expected, IdTokenAlg, MAX_KEY_SET_LEN, MAX_KEYS, MAX_TOKEN_LEN, ProviderKeys,
};
use pqauth_types::Timestamp;
use serde_json::Value;

/// The issuer of the oracle.
pub const ISSUER: &str = "https://accounts.example.com";
/// The client identifier of the oracle.
pub const CLIENT: &str = "client-1";
/// The other client identifier that the oracle permits in `aud` and in `azp`.
pub const PERMITTED: &str = "android-client";
/// The nonce of the oracle.
pub const NONCE: &str = "n-0S6_WzA2Mj";
/// The time of the oracle, in seconds since the Unix epoch.
pub const NOW: u64 = 1_800_000_000;

/// The key set of the oracle: one key of each type. The keys are not real keys.
pub const KEYS: &str = r#"{"keys":[
  {"kty":"RSA","kid":"r1","n":"xcXFxcXFxcXFxcXF","e":"AQAB"},
  {"kty":"EC","crv":"P-256","kid":"e1","x":"ERERERERERERERERERERERERERERERERERERERERERE","y":"IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI"},
  {"kty":"OKP","crv":"Ed25519","kid":"o1","x":"MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM"}
]}"#;

const ALL: [IdTokenAlg; 7] = [
    IdTokenAlg::MlDsa44,
    IdTokenAlg::MlDsa65,
    IdTokenAlg::MlDsa87,
    IdTokenAlg::Rs256,
    IdTokenAlg::Ps256,
    IdTokenAlg::Es256,
    IdTokenAlg::EdDsa,
];

/// A verifier that accepts each signature. Thus the fuzzer gets to the claim checks with a
/// classical algorithm.
struct AcceptAll;

impl ForeignVerifier for AcceptAll {
    fn supports(&self, _alg: ForeignAlg) -> bool {
        true
    }

    fn check_key(&self, _alg: ForeignAlg, _key: &ForeignKey<'_>) -> Result<(), Invalid> {
        Ok(())
    }

    fn verify(
        &self,
        _alg: ForeignAlg,
        _key: &ForeignKey<'_>,
        _msg: &[u8],
        _sig: &[u8],
    ) -> Result<(), Invalid> {
        Ok(())
    }
}

fn verify(data: &[u8], classical: Option<&dyn ForeignVerifier>, from_client: bool) -> bool {
    let Ok(token) = core::str::from_utf8(data) else {
        return false;
    };
    let keys = ProviderKeys::from_json(KEYS.as_bytes()).unwrap();
    let now = Timestamp::from_unix_micros(i64::try_from(NOW).unwrap() * 1_000_000).unwrap();
    let permitted = [PERMITTED];
    let mut expected = Expected::new(&ALL, ISSUER, CLIENT, NONCE, Duration::from_secs(600), now)
        .with_permitted_clients(&permitted);
    if from_client {
        expected = expected.with_any_client_in_aud();
    }
    let Ok(verified) = id_token::verify(token, &keys, classical, &expected) else {
        return false;
    };

    // The token is a compact JWS of 16 KiB or less.
    assert!(token.len() <= MAX_TOKEN_LEN);
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let header: Value = serde_json::from_slice(&base64url::decode(parts[0]).unwrap()).unwrap();
    let claims: Value = serde_json::from_slice(&base64url::decode(parts[1]).unwrap()).unwrap();

    // The algorithm of the result is the algorithm of the header, and no crit is present.
    assert_eq!(
        IdTokenAlg::from_name(header["alg"].as_str().unwrap()),
        Some(verified.alg())
    );
    assert!(header.get("crit").is_none());
    assert!(header.get("typ").is_none_or(|typ| typ == "JWT"));

    // The claims obey OAC-10.
    assert_eq!(claims["iss"], ISSUER);
    assert_eq!(claims["nonce"], NONCE);
    // aud is one text or a list of texts. It contains the client, and each value is the client
    // or the permitted client. With more than one value, azp is present.
    let is_client = |value: &Value| value == CLIENT || value == PERMITTED;
    let audiences: Vec<&Value> = match &claims["aud"] {
        Value::Array(items) => items.iter().collect(),
        item => vec![item],
    };
    assert!(from_client || audiences.iter().any(|aud| *aud == CLIENT));
    assert_ne!(audiences.len(), 0);
    assert!(audiences.iter().all(|aud| is_client(aud)));
    match claims.get("azp") {
        None => assert!(audiences.len() <= 1),
        Some(azp) => assert!(is_client(azp)),
    }
    if let Some(nbf) = claims.get("nbf") {
        assert!(nbf.as_u64().unwrap() <= NOW + 60);
    }
    let exp = claims["exp"].as_u64().unwrap();
    let iat = claims["iat"].as_u64().unwrap();
    assert!(NOW < exp.saturating_add(60));
    assert!(iat <= NOW + 60);
    assert!(NOW <= iat.saturating_add(660));
    let sub = claims["sub"].as_str().unwrap();
    assert_eq!(sub, verified.subject());
    assert!((1..=255).contains(&sub.len()));
    assert!(
        sub.bytes()
            .all(|byte| byte.is_ascii() && !byte.is_ascii_control())
    );
    true
}

/// An accepted token is a compact JWS whose header and claims obey OAC-10.
pub fn id_token(data: &[u8]) {
    let accepted = verify(data, Some(&AcceptAll), false);
    // OAC-14: with the setting of a sign-in with an ID token from the client, aud can have only
    // the permitted client. Each token of the redirect flow also passes.
    let accepted_from_client = verify(data, Some(&AcceptAll), true);
    assert!(!accepted || accepted_from_client);
    // With no classical verifier, only an ML-DSA token can pass. The keys of the oracle have
    // no ML-DSA key. Thus no token passes.
    assert!(!verify(data, None, false));
}

/// Gives `true` if the oracle accepts the token. The corpus test uses it.
pub fn id_token_is_accepted(data: &[u8]) -> bool {
    verify(data, Some(&AcceptAll), false)
}

/// An accepted key set is a JSON object of 256 KiB or less with 100 keys or fewer. The set
/// keeps only some of these keys.
pub fn key_set(data: &[u8]) {
    let Ok(keys) = ProviderKeys::from_json(data) else {
        return;
    };
    assert!(data.len() <= MAX_KEY_SET_LEN);
    let value: Value = serde_json::from_slice(data).expect("an accepted key set must be JSON");
    let items = value["keys"]
        .as_array()
        .expect("an accepted key set must have a keys array");
    assert!(items.len() <= MAX_KEYS);
    assert_eq!(keys.len(), items.iter().filter(|item| usable(item)).count());
}

/// Gives `true` if pqauth must keep the key (OAC-10). This function reads the key again with
/// the rules of the record, without the code under test.
fn usable(item: &Value) -> bool {
    let Some(key) = item.as_object() else {
        return false;
    };
    let text = |name: &str| key.get(name).and_then(Value::as_str);
    let len = |name: &str| {
        text(name)
            .and_then(|value| base64url::decode(value).ok())
            .map(|bytes| bytes.len())
    };
    let private = ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];
    if private.iter().any(|name| key.contains_key(*name)) {
        return false;
    }
    if key.contains_key("use") && text("use") != Some("sig") {
        return false;
    }
    if let Some(ops) = key.get("key_ops") {
        let correct = [
            serde_json::json!(["verify"]),
            serde_json::json!(["verify", "sign"]),
            serde_json::json!(["sign", "verify"]),
        ];
        if !correct.contains(ops) {
            return false;
        }
    }
    if key.get("kid").is_some_and(|kid| !kid.is_string()) {
        return false;
    }
    let alg = key.get("alg").map(Value::as_str);
    let alg_is = |names: &[&str]| alg.is_none_or(|alg| alg.is_some_and(|alg| names.contains(&alg)));
    match (text("kty"), text("crv")) {
        (Some("AKP"), _) => match alg {
            Some(Some("ML-DSA-44")) => len("pub") == Some(1312),
            Some(Some("ML-DSA-65")) => len("pub") == Some(1952),
            Some(Some("ML-DSA-87")) => len("pub") == Some(2592),
            _ => false,
        },
        (Some("RSA"), _) => alg_is(&["RS256", "PS256"]) && len("n").is_some() && len("e").is_some(),
        (Some("EC"), Some("P-256")) => {
            alg_is(&["ES256"]) && len("x") == Some(32) && len("y") == Some(32)
        }
        (Some("OKP"), Some("Ed25519")) => alg_is(&["EdDSA"]) && len("x") == Some(32),
        _ => false,
    }
}

/// Gives `true` if the key set has a key that pqauth can use. The corpus test uses it.
pub fn key_set_has_keys(data: &[u8]) -> bool {
    key_set(data);
    ProviderKeys::from_json(data).is_ok_and(|keys| !keys.is_empty())
}

/// The origin that the provider definition of the oracle names, in addition to the origin of
/// [`ISSUER`] (OAC-11).
pub const NAMED_ORIGIN: &str = "https://oauth2.example.com";

/// Gives the origin of an HTTPS URL as a text: the scheme and the authority.
fn origin_text(url: &str) -> String {
    let rest = url.strip_prefix("https://").unwrap();
    let authority = rest.split(['/', '?']).next().unwrap();
    format!("https://{authority}")
}

/// Reads a discovery document of [`ISSUER`] with the named origin [`NAMED_ORIGIN`].
fn discovery_document_of(data: &[u8]) -> Option<pqauth_oauth_client::discovery::ProviderMetadata> {
    use pqauth_codec::origin::Origin;
    use pqauth_oauth_client::discovery::ProviderMetadata;
    let named = [Origin::parse(NAMED_ORIGIN).unwrap()];
    ProviderMetadata::from_json(data, ISSUER, &named).ok()
}

/// An accepted discovery document is a JSON object of 256 KiB or less with the issuer of the
/// configuration. Each address obeys the rules for an endpoint. Only an address on the origin
/// of the issuer or on the named origin is from the configuration (OAC-11).
pub fn discovery_document(data: &[u8]) {
    use pqauth_core::ports::UrlSource;
    use pqauth_oauth_client::discovery::{Endpoint, MAX_DOCUMENT_LEN};
    let Some(metadata) = discovery_document_of(data) else {
        return;
    };
    assert!(data.len() <= MAX_DOCUMENT_LEN);
    let value: Value = serde_json::from_slice(data).expect("an accepted document must be JSON");
    assert_eq!(value["issuer"], ISSUER);
    let check = |name: &str, endpoint: &Endpoint| {
        let url = endpoint.url();
        assert_eq!(value[name], url, "{name}");
        assert!(url.starts_with("https://"), "{url}");
        assert!(!url.contains('#'), "{url}");
        assert!(url.bytes().all(|byte| byte.is_ascii_graphic()), "{url}");
        let origin = origin_text(url);
        assert!(!origin.contains('@'), "{url}");
        let trusted = origin == origin_text(ISSUER) || origin == NAMED_ORIGIN;
        let expected = if trusted {
            UrlSource::Configuration
        } else {
            UrlSource::Outside
        };
        assert_eq!(endpoint.source(), expected, "{url}");
    };
    check("authorization_endpoint", metadata.authorization_endpoint());
    check("token_endpoint", metadata.token_endpoint());
    check("jwks_uri", metadata.jwks_uri());
    match metadata.userinfo_endpoint() {
        Some(endpoint) => check("userinfo_endpoint", endpoint),
        None => assert!(value.get("userinfo_endpoint").is_none()),
    }
    let iss = value.get("authorization_response_iss_parameter_supported");
    assert_eq!(
        metadata.iss_parameter_supported(),
        iss.is_some_and(|iss| iss == true)
    );
}

/// Gives `true` if the oracle accepts the discovery document. The corpus test uses it.
pub fn discovery_document_is_accepted(data: &[u8]) -> bool {
    discovery_document(data);
    discovery_document_of(data).is_some()
}
