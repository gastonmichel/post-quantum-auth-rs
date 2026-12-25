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

fn verify(data: &[u8], classical: Option<&dyn ForeignVerifier>) -> bool {
    let Ok(token) = core::str::from_utf8(data) else {
        return false;
    };
    let keys = ProviderKeys::from_json(KEYS.as_bytes()).unwrap();
    let now = Timestamp::from_unix_micros(i64::try_from(NOW).unwrap() * 1_000_000).unwrap();
    let expected = Expected::new(&ALL, ISSUER, CLIENT, NONCE, Duration::from_secs(600), now);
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
    let aud = &claims["aud"];
    assert!(aud == CLIENT || aud.as_array().unwrap().iter().any(|item| item == CLIENT));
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
    verify(data, Some(&AcceptAll));
    // With no classical verifier, only an ML-DSA token can pass. The keys of the oracle have
    // no ML-DSA key. Thus no token passes.
    assert!(!verify(data, None));
}

/// Gives `true` if the oracle accepts the token. The corpus test uses it.
pub fn id_token_is_accepted(data: &[u8]) -> bool {
    verify(data, Some(&AcceptAll))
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
    assert!(keys.len() <= items.len());
}

/// Gives `true` if the key set has a key that pqauth can use. The corpus test uses it.
pub fn key_set_has_keys(data: &[u8]) -> bool {
    key_set(data);
    ProviderKeys::from_json(data).is_ok_and(|keys| !keys.is_empty())
}
